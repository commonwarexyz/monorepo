//! Stable-leader experiment for commonware-deployer. Each deployment uses
//! fresh signing keys and a new storage directory on every validator.

mod activity;
mod config;
mod external;
mod load;
mod renewal;
mod service;
mod workload;

use alloy_primitives::{B256, Bytes, TxKind, U256, hex};
use clap::{Parser, Subcommand};
use commonware_allocator::mailloc::{Config, Mailloc};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::Signer as _;
use commonware_cryptography_wots_c::consensus::EpochConfig;
use commonware_deployer::aws::Hosts;
use commonware_evm::{
    BaseFee, ChannelSink, EvmConfig, EvmNode, Fork, Forks, GenesisAccount, NetworkLimits,
    OrchestratorConfig, OutboxEvent, ValidatorNetwork, WotsCPreset, channels,
    consensus::wots::{self, Identity, IdentityKey},
    lookup_peers,
    rules::{
        AaAuthMode, AdminValidatorPolicy, DEFAULT_BASE_FEE, EpochPeers, PEER_HISTORY,
        VALIDATOR_PRECOMPILE_ADDRESS, ValidatorPeer,
        aa::wots::Witness,
        staking::{PEER_SET_LIMIT, voting},
    },
    types::P2P_NAMESPACE,
};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    authenticated::{self, lookup},
};
use commonware_parallel::{Rayon, Strategy as _, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Spawner as _, Strategizer as _, Supervisor as _,
    buffer::paged::CacheRef,
    tokio::{
        self as runtime,
        telemetry::{self, Logs},
    },
};
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZUsize,
    ordered::{Map, Set},
};
use config::{Generate, LEADER, PORT, Role, Settings};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracing::info;

#[global_allocator]
static ALLOCATOR: Mailloc = Mailloc::with_config(Config::new().pin(16 << 30));

const READY: u64 = 7;
const REGISTRATION: u64 = 8;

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
    let runner = runtime::Runner::new(config);
    if settings.blocks_per_epoch <= wots::SHORT_EPOCH_LENGTH {
        runner.start(|ctx| run::<wots::ShortTree>(ctx, settings, hosts));
    } else {
        runner.start(|ctx| run::<wots::VoteTree>(ctx, settings, hosts));
    }
}

async fn run<E: EpochConfig>(ctx: runtime::Context, settings: Settings, hosts: Hosts) {
    telemetry::init(
        ctx.child("telemetry"),
        Logs {
            level: tracing::Level::INFO,
            json: true,
        },
        Some((Ipv4Addr::UNSPECIFIED, 9090).into()),
        None,
    );

    let signer =
        IdentityKey::decode(Copying(&hex::decode(&settings.key).unwrap())).expect("identity");
    let name = signer.public_key();
    let names = Set::try_from(
        settings
            .peers
            .iter()
            .map(config::Peer::identity)
            .collect::<Vec<_>>(),
    )
    .expect("unique validator names");
    let leader = names.get(LEADER).unwrap().clone();
    let trusted_relay = settings.trusted_relay;
    assert!(
        !trusted_relay || settings.service.is_none(),
        "trusted relay needs a separate authenticated generator"
    );

    // A single stable term spans every successful view of each real epoch.
    let wallets = settings.addresses();
    let recorded = settings.activity.as_ref();
    let expected = recorded.map_or_else(
        || wallets.len() * settings.rounds,
        |a| wallets.len() + a.count,
    );

    // Only the separate generator can sign and submit the workload.
    let generator = match &settings.role {
        Role::Validator { generator, .. } => {
            assert_eq!(
                generator.is_some(),
                name == leader && settings.service.is_none()
            );
            assert!(
                !trusted_relay || generator.is_some(),
                "only the leader can trust the generator"
            );
            generator
        }
        Role::Generator { wallet_seed } => {
            assert!(names.position(&name).is_none());
            info!(expected, wallets = wallets.len(), "preparing");
            let strategy = ctx.strategy(NZUsize!(settings.workers));
            let window = load::prepare(&settings, wallet_seed, &wallets, &strategy);
            let link = external::connect(
                ctx.child("submission"),
                &hosts,
                signer,
                leader,
                strategy.clone(),
                true,
                trusted_relay,
            )
            .await;
            external::generate(ctx, link, window, expected, strategy, trusted_relay).await;
            return futures::future::pending().await;
        }
    };

    // Every benchmark validator uses the same price for the presigned workload.
    let index = names.position(&name).expect("validator name");
    let preset = WotsCPreset::<E>::new(signer.clone(), Some(settings.votes()));
    let fork = Fork {
        term_length: E::SLOTS.try_into().expect("term length"),
        rotate_epoch_leader: false,
        blocks_per_epoch: settings.blocks_per_epoch,
        block_gas_limit: settings.block_gas_limit,
        base_fee: if settings.service.is_some() {
            BaseFee::default()
        } else {
            BaseFee::Fixed(DEFAULT_BASE_FEE)
        },
        state_gas_per_byte: settings.state_gas_per_byte,
        require_access_lists: settings.require_access_lists,
        ..Default::default()
    };
    let mut evm = EvmConfig {
        forks: Forks::new(fork).expect("valid genesis rules"),
        empty_block_wait: Duration::from_millis(100),
        state_cache_bytes: usize::from(settings.state_cache_mib) << 20,
        mempool: recorded
            .map(|trace| trace.mempool(names.len()))
            .unwrap_or_default(),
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
    let limits = evm.forks.limits();
    assert_eq!(evm.genesis_alloc.len(), wallets.len());
    let checks = settings.service.is_none().then(|| {
        settings
            .workload
            .install(&mut evm.genesis_alloc, wallets.len(), recorded)
    });

    // The registry identifies each validator independently of the workload.
    let validators = names.iter().map(voting::sender).collect::<HashSet<_>>();
    assert_eq!(validators.len(), settings.peers.len());
    assert!(
        validators
            .iter()
            .all(|id| !evm.genesis_alloc.contains_key(id))
    );
    info!(
        index,
        expected,
        workload = ?settings.workload,
        gas_limit = fork.block_gas_limit,
        blocks_per_epoch = fork.blocks_per_epoch,
        term_length = fork.term_length,
        state_gas_per_byte = fork.state_gas_per_byte,
        require_access_lists = fork.require_access_lists,
        optimistic_views = settings.optimistic_views,
        workers = settings.workers,
        page_cache_mib = settings.page_cache_mib.get(),
        state_cache_mib = settings.state_cache_mib,
        wallets = wallets.len(),
        markets = recorded.map_or(0, |t| t.markets),
        "preparing"
    );

    // Separate child execution from the parent commitment. A trusted relay
    // moves the leader's signature checks from admission to proposal, so
    // those workers must be available to the shared pool.
    let execution = settings.workers / 5;
    let ingress = if name == leader && !trusted_relay {
        (settings.workers - settings.workers / 3).min(settings.workers - execution - 1)
    } else {
        0
    };
    let strategy = ctx.strategy(NZUsize!(settings.workers - ingress - execution));
    let admission = NonZeroUsize::new(ingress)
        .map(|workers| {
            let pool = ThreadPoolBuilder::new(workers)
                .build()
                .expect("admission worker pool");
            Rayon::with_pool(Arc::new(pool))
        })
        .unwrap_or_else(|| strategy.clone());
    let execution = NonZeroUsize::new(execution)
        .map(|workers| ctx.strategy(workers))
        .unwrap_or_else(|| strategy.clone());

    // The authenticated stream starts its first read as soon as the dial succeeds.
    let submission = generator.as_ref().map(|key| {
        let peer =
            Identity::decode(Copying(&hex::decode(key).unwrap())).expect("generator identity");
        assert!(names.position(&peer).is_none());
        external::connect(
            ctx.child("submission"),
            &hosts,
            signer.clone(),
            peer,
            strategy.clone(),
            false,
            trusted_relay,
        )
    });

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
        .enumerate()
        .map(|(i, p)| {
            let ip = hosts
                .hosts
                .iter()
                .find(|h| h.name == p.name)
                .expect("deployer host")
                .ip;
            let id = p.identity();
            let mut peer = ValidatorPeer::symmetric(id.clone(), SocketAddr::new(ip, PORT));
            peer.submission = settings.service.as_ref().and_then(|cfg| cfg.endpoint(i));
            peer.voting_roots = p
                .roots
                .as_ref()
                .map(|bytes| Bytes::from(hex::decode(bytes).expect("genesis roots")));
            (id, peer)
        })
        .collect::<Vec<_>>();
    let peers = EpochPeers::new(Map::try_from(addresses).unwrap());
    let limit = authenticated::peer_set_limit(names.iter(), &name);
    let peer_limit = if settings.service.is_some() {
        NZUsize!(PEER_SET_LIMIT)
    } else {
        limit
    };
    let sizes = NetworkLimits::for_fixed_committee::<WotsCPreset<E>>(names.len() as u32, limits)
        .expect("valid network budget");
    let mut config = lookup::Config::recommended(
        transport,
        P2P_NAMESPACE,
        (Ipv4Addr::UNSPECIFIED, PORT).into(),
        peer_limit,
        sizes.max_message_size(),
        NZUsize!(1024),
    );
    config.tracked_peer_sets = NZUsize!(PEER_HISTORY);
    config.dial_frequency = NZDuration!(Duration::from_millis(100));
    config.peer_connection_cooldown = Duration::from_secs(8);
    let (mut network, oracle) = lookup::Network::new(ctx.child("peers"), config);
    let mut track = lookup_peers(oracle.clone(), entry);
    track(Epoch::zero(), &peers).expect("install peers for the readiness barrier");
    let admin = settings
        .service
        .as_ref()
        .map_or(alloy_primitives::Address::ZERO, |cfg| cfg.admin);
    let staking = AdminValidatorPolicy::new(admin, peers.validators).with_wots::<E>();
    let quota = Quota::per_second(NZU32!(100_000)).allow_burst(NZU32!(128));
    let channels = ValidatorNetwork::register(
        |id| {
            let max_size = sizes.channel(id);
            let capacity = queue_capacity(id, max_size, names.len(), settings.optimistic_views);
            network.register_bounded(id, quota, max_size, capacity)
        },
        oracle.clone(),
        oracle,
        Some(track),
    );
    let (mut tx, mut rx) = network.register_bounded(READY, quota, 5, limit);
    let registration =
        network.register_bounded(REGISTRATION, Quota::per_second(NZU32!(2)), 32 * 1024, limit);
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
    info!(index, "waiting for authenticated peers");
    let link = rendezvous(
        &name,
        &names,
        &connected,
        async || rx.recv().await.expect("readiness channel"),
        submission,
    )
    .await;

    // Let slower replicas hear the final announcement before dropping this channel.
    ctx.sleep(Duration::from_secs(1)).await;
    beacon.abort();
    info!(index, peers = names.len() - 1, "connected");

    let (sink, mut blocks) = ChannelSink::new();
    let mut options = OrchestratorConfig {
        leader_timeout: Duration::from_secs(4),
        certification_timeout: Duration::from_secs(5),
        // A missing block holds up every later height. On a single-region
        // network, try another peer after several block intervals.
        fetch_timeout: Duration::from_millis(500),
        optimistic_views: u64::from(settings.optimistic_views),
        ..Default::default()
    };

    // Keep four short epochs available for backfill. A longer signing
    // schedule does not require retaining more full block bodies.
    if let Some(prune) = &mut options.prune_config {
        prune.retained_marshal_blocks = PEER_HISTORY * wots::SHORT_EPOCH_LENGTH as usize;
    }
    let page_size = NZU16!(4096);
    let pages_per_mib = (1 << 20) / usize::from(page_size.get());
    let pages = usize::from(settings.page_cache_mib.get()) * pages_per_mib;
    let cache = CacheRef::new(page_size, NZUsize!(pages));
    let forks = evm.forks.clone();
    let (node, _driver) = EvmNode::builder(evm, preset, staking, strategy.clone())
        .with_execution_strategy(execution)
        .with_sink(sink)
        .start(ctx.child("validator"), cache, channels, options)
        .await
        .expect("validator start");
    let mut renew = renewal::start::<E>(
        ctx.child("renewal"),
        &settings,
        index,
        node.clone(),
        registration,
        forks,
    );

    // Arbitrary client calls can revert and can come from any account.
    // Service validators accept client transactions until shutdown.
    let Some(mut check) = checks else {
        return service::run(ctx, node, admission, blocks, renew).await;
    };
    let mut server = match link {
        Some(link) => Some(
            external::Server::new(ctx.child("admission"), link, node, admission, trusted_relay)
                .await,
        ),
        None => None,
    };
    let start = Instant::now();

    // Only contiguous, successful, applied transactions count. Every replica records
    // the same height and hash so the collector can use the last observed finality.
    let mut traders = HashSet::new();
    let mut total = 0;
    let mut height = 0;
    let mut previous: Option<B256> = None;
    while total < expected {
        // The first applied block establishes the parent for admission.
        let event = match &mut server {
            Some(server) if height > 0 => server.next(&mut blocks).await,
            _ => blocks.recv().await,
        };
        let Some(OutboxEvent::Block(block)) = event else {
            panic!("non-contiguous delivery");
        };
        let elapsed_us = start.elapsed().as_micros() as u64;
        let time_us = now_us();
        height += 1;
        assert_eq!(block.number(), height);
        assert_eq!(block.header.base_fee_per_gas, Some(DEFAULT_BASE_FEE));
        assert!(previous.is_none_or(|hash| block.header.parent_hash == hash));
        assert!(block.header.block_access_list_hash.is_none());
        previous = Some(block.hash);
        assert_eq!(&block.leader[..], leader.as_ref());
        assert_eq!(block.receipts.len(), block.transactions.len());

        // Registration transactions use the same gas budget, consensus and
        // state roots. Only user transactions count toward workload throughput.
        let mut registrations = 0;
        for (sender, receipt) in block.senders.iter().zip(&block.receipts) {
            assert_eq!(receipt.tx_type, 0x7a);
            assert!(receipt.status);
            if validators.contains(sender) {
                registrations += 1;
                let validator = names
                    .iter()
                    .position(|n| voting::sender(n) == *sender)
                    .unwrap();
                info!(
                    index,
                    height,
                    epoch = block.epoch,
                    validator,
                    success = receipt.status,
                    "vote registration"
                );
            }
        }
        let count = block.transactions.len() - registrations;
        renew(&block);
        let opening = recorded.is_some() && total < wallets.len();

        // Check receipts and the signed workload in parallel.
        let (fills, (openings, bytes)) = strategy.join(
            || {
                let fills = check.applied(&block, opening, &validators, count);
                if recorded.is_some() && !opening {
                    traders.extend(
                        block
                            .senders
                            .iter()
                            .filter(|s| !validators.contains(*s))
                            .copied(),
                    );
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
                        if validators.contains(sender) {
                            assert_eq!(tx.auth_mode, AaAuthMode::VoteKeys as u8);
                            assert_eq!(tx.nonce, block.epoch + 1);
                            assert_eq!((tx.max_fee_per_gas, tx.max_priority_fee_per_gas), (0, 0));
                            assert!(tx.value.is_zero() && tx.signers.is_empty());
                            assert_eq!(tx.to, TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS));
                            return (openings, bytes);
                        }
                        assert_eq!(tx.nonce_key, 0);
                        assert_eq!(tx.signers.len(), 1);
                        let proof =
                            Witness::parse(&tx.signers[0].signature).expect("WOTS+C payment");
                        assert_eq!(proof.cursor(), tx.nonce);
                        assert_eq!(
                            tx.value,
                            if opening {
                                U256::ZERO
                            } else {
                                settings.workload.amount()
                            }
                        );
                        (
                            openings + usize::from(!tx.bootstrap_spec.is_empty()),
                            bytes + raw.len(),
                        )
                    },
                    |a, b| (a.0 + b.0, a.1 + b.1),
                )
            },
        );

        // Retire only the exact signed requests observed in the applied block.
        if height == 1 && index == LEADER {
            assert_eq!(count, 0);
            info!(index, time_us = now_us(), "submitting");
        }
        if let Some(server) = &mut server {
            server.applied(&block, &validators).await;
        }
        let finalized_us = block
            .finalized_at
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        if recorded.is_some() {
            assert_eq!(openings, if opening { count } else { 0 });
        }
        total += count;
        assert!(total <= expected);
        info!(index, height, epoch = block.epoch, view = block.view, elapsed_us, time_us,
            count, total, openings, fills, bytes, registrations, finalized_us,
            encoded = block.encoded_bytes, gas = block.header.gas_used,
            hash = %block.hash, state = %block.header.state_root, next = block.voting_commitment.is_some(), "applied");
    }
    if let Some(server) = server {
        server.finish().await;
    }
    if let Some(trace) = recorded {
        assert_eq!(traders.len(), trace.wallets);
        check.finish(trace.count);
    } else {
        check.finish(total);
    }
    info!(index, height, total, active = traders.len(), "complete");
    futures::future::pending::<()>().await;
}

async fn rendezvous<T>(
    name: &Identity,
    names: &Set<Identity>,
    connected: &AtomicBool,
    mut receive: impl AsyncFnMut() -> (Identity, commonware_runtime::IoBuf),
    submission: Option<impl Future<Output = T>>,
) -> Option<T> {
    // Only the workload leader has a generator. Other validators announce
    // readiness as soon as they have heard from the whole committee.
    //
    //   followers    hello ----> ready -----------------------> start
    //   leader       hello ----> wait for all ----> dial ----> ready
    //   generator                                   accept --> read
    let mut seen = BTreeSet::new();
    let mut ready = BTreeSet::<Identity>::new();
    while ready.len() + 1 < names.len() {
        let (sender, status) = receive().await;
        if &sender == name || names.position(&sender).is_none() {
            continue;
        }
        if !matches!(status.as_ref(), b"hello" | b"ready") {
            continue;
        }
        seen.insert(sender.clone());
        if submission.is_none() && seen.len() + 1 == names.len() {
            connected.store(true, Ordering::Relaxed);
        }
        if status.as_ref() == b"ready" {
            ready.insert(sender);
        }
    }

    // Dial last so peer discovery cannot exhaust the generator's read timeout.
    let link = submission?.await;
    connected.store(true, Ordering::Relaxed);
    Some(link)
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

// A follower can receive one shard per remote member in each live view.
// Cap the bytes as well as the fanout when the host raises the gas limit.
//
//   one view      1 assigned + (validators - 2) relayed
//   live views    1 current  + optimistic successors
fn queue_capacity(id: u64, max_size: u32, validators: usize, optimistic_views: u8) -> NonZeroUsize {
    let slots = if id == channels::BROADCAST {
        let views = 1 + usize::from(optimistic_views);
        let burst = views * (validators - 1);
        let budget = views.saturating_mul(192 << 20);
        burst.min(budget / max_size as usize)
    } else {
        (64 << 20) / max_size as usize
    };
    NonZeroUsize::new(slots).unwrap_or(NonZeroUsize::MIN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::MaxEncodeSize as _;
    use commonware_consensus::simplex::types::Vote;
    use commonware_evm::{BlockLimits, types::block::CodingCommitment};
    use commonware_p2p::utils::mux::prefixed;
    use commonware_runtime::{Clock, deterministic};

    #[test]
    fn leader_opens_the_submission_stream_after_the_last_peer_is_ready() {
        deterministic::Runner::default().start(|ctx| async move {
            let leader = IdentityKey::from_seed(1).public_key();
            let peer = IdentityKey::from_seed(2).public_key();
            let names = Set::try_from(vec![leader.clone(), peer.clone()]).unwrap();
            let connected = AtomicBool::new(false);
            let start = ctx.current();
            let delay = Duration::from_secs(65);
            let mut hello = true;

            // The peer sees the leader immediately but takes longer than a
            // stream read timeout to reach the rest of the committee.
            let receive = async || {
                let status = if std::mem::take(&mut hello) {
                    b"hello"
                } else {
                    ctx.sleep(delay).await;
                    b"ready"
                };
                (peer.clone(), commonware_runtime::IoBuf::from(&status[..]))
            };
            let dial = async {
                assert!(ctx.current() >= start + delay);
                assert!(!connected.load(Ordering::Relaxed));
            };
            assert_eq!(
                rendezvous(&leader, &names, &connected, receive, Some(dial)).await,
                Some(())
            );
            assert!(connected.load(Ordering::Relaxed));
        });
    }

    #[test]
    fn a_follower_can_queue_the_full_vote_burst() {
        // The largest vote includes a fallback signature and the epoch prefix.
        type Ballot = Vote<wots::Scheme<wots::ShortTree>, CodingCommitment<Identity>>;
        let validators = 50;
        let limits = BlockLimits::new(3_112_425_000).unwrap();
        let sizes =
            NetworkLimits::for_fixed_committee::<WotsCPreset<wots::ShortTree>>(validators, limits)
                .unwrap();
        let maximum = sizes.channel(channels::VOTES);
        assert!(maximum as usize >= prefixed(Ballot::MAX_ENCODE_SIZE));

        // Finalize votes can arrive alongside the next leader's notarize vote.
        //
        //   remote voters   49
        //   live views       1 current + 3 optimistic
        //   votes per view   1 notarize + 1 finalize or nullify
        let ahead = 3;
        let slots = queue_capacity(channels::VOTES, maximum, validators as usize, ahead).get();
        let burst = 2 * (validators as usize - 1) * (1 + usize::from(ahead));
        assert!(slots >= burst, "{slots} slots cannot hold {burst} votes");
        assert!(slots * maximum as usize <= 64 << 20);
    }

    #[test]
    fn a_follower_can_queue_the_full_shard_burst() {
        // All peers can relay their assigned shards before the first view drains.
        for validators in [4, 50, 256] {
            for gas in [3_112_425_000, 3_735_000_000] {
                let limits = BlockLimits::new(gas).unwrap();
                let sizes =
                    NetworkLimits::for_fixed_committee::<WotsCPreset>(validators, limits).unwrap();
                let count = validators as usize;
                let maximum = sizes.channel(channels::BROADCAST);
                for ahead in [0, 3, 8, 16] {
                    let slots = queue_capacity(channels::BROADCAST, maximum, count, ahead).get();
                    let views = 1 + usize::from(ahead);
                    assert_eq!(slots, (count - 1) * views);
                    assert!(slots * maximum as usize <= views * (192 << 20));
                }

                // Backfill still admits a whole block and its certificate.
                let backfill = sizes.channel(channels::BACKFILL);
                assert!(backfill as usize > limits.body());
                assert_eq!(
                    queue_capacity(channels::BACKFILL, backfill, count, 16).get(),
                    1
                );
            }
        }
    }
}

//! A disposable chain with one WOTS+C validator and a fresh WOTS+C wallet.

#[cfg(feature = "exoware")]
mod exoware;

use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use anyhow::{Context as _, Result, bail, ensure};
use clap::Parser;
use commonware_allocator::mailloc::Mailloc;
use commonware_codec::Encode as _;
use commonware_consensus::types::Epoch;
use commonware_cryptography::{Secret, Signer as _};
use commonware_evm::{
    ChannelSink, EvmConfig, EvmNode, FinalizedBlock, Fork, Forks, GenesisAccount, NetworkLimits,
    OrchestratorConfig, OutboxEvent, ValidatorNetwork, WotsCPreset,
    consensus::{start_validator, wots},
    lookup_peers,
    rules::{
        AaAuthMode, AdminValidatorPolicy, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, PEER_HISTORY,
        TxAaNative, ValidatorPeer, aa::wots::wallet::Wallet,
    },
    types::P2P_NAMESPACE,
};
use commonware_glue::stateful::Application as _;
use commonware_macros::select;
use commonware_p2p::authenticated::lookup;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio as runtime,
};
use commonware_utils::{NZU16, NZU32, NZUsize, channel::mpsc, ordered::Map};
use std::{
    collections::{BTreeSet, VecDeque},
    net::Ipv4Addr,
    num::NonZeroU16,
    sync::Arc,
    time::Duration,
};

#[global_allocator]
static ALLOCATOR: Mailloc = Mailloc::new();

const BOB: Address = Address::repeat_byte(0x22);
const AMOUNT: u64 = 17;

#[derive(Parser)]
#[command(about = "Finalize two WOTS+C payments on a local Commonware EVM chain")]
struct Args {
    /// Demo handshake seed. Voting and wallet keys are fresh on every run.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long, default_value_t = DEFAULT_CHAIN_ID)]
    chain_id: u64,
    /// Gas per new state byte. Use zero for Osaka pricing.
    #[arg(long, default_value_t = commonware_evm::rules::evm::STATE_GAS_PER_BYTE)]
    state_gas_per_byte: u16,
    /// Require transactions to declare additional accounts and persistent storage slots.
    #[arg(long)]
    require_access_lists: bool,
    /// Loopback port for authenticated validator traffic.
    #[arg(long, default_value_t = NZU16!(8228))]
    port: NonZeroU16,
    /// Exoware Store or simulator endpoint.
    #[cfg(feature = "exoware")]
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    store_url: String,
}

#[cfg(feature = "exoware")]
struct Local(commonware_evm::NodeHandle<runtime::Context, Sequential>);

// Take a ready prefix without waiting for a batch to fill. The first event
// after a gap cannot supply the missing state changes.
async fn next_blocks(
    finalized: &mut mpsc::UnboundedReceiver<OutboxEvent>,
    head: &mut (u64, B256),
) -> Result<Vec<Arc<FinalizedBlock>>> {
    let mut events = Vec::new();
    ensure!(
        finalized.recv_many(&mut events, 32).await > 0,
        "finalized block channel closed"
    );
    let mut blocks = Vec::with_capacity(events.len());
    for event in events {
        let OutboxEvent::Block(block) = event else {
            bail!("gap in finalized history after block {}", head.0);
        };
        ensure!(
            head.0.checked_add(1) == Some(block.number()) && block.header.parent_hash == head.1,
            "disconnected block {}",
            block.number()
        );
        *head = (block.number(), block.hash);
        blocks.push(block);
    }
    Ok(blocks)
}

fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt::init();
    let directory = tempfile::tempdir()?;
    let config = runtime::Config::new().with_storage_directory(directory.path().to_owned());
    runtime::Runner::new(config).start(|context| run(context, args))
}

async fn run(context: runtime::Context, args: Args) -> Result<()> {
    // Fund a new wallet. A new seed on every run lets us discard the signing journal at exit.
    let wallet = Wallet::native(&Secret::new(rand::random()), args.chain_id);
    let config = EvmConfig {
        chain_id: args.chain_id,
        forks: Forks::new(Fork {
            blocks_per_epoch: wots::SHORT_EPOCH_LENGTH,
            state_gas_per_byte: args.state_gas_per_byte,
            require_access_lists: args.require_access_lists,
            ..Default::default()
        })?,
        empty_block_wait: Duration::from_millis(250),
        genesis_alloc: [(
            wallet.address(),
            GenesisAccount {
                balance: U256::from(10u64.pow(18)),
                ..Default::default()
            },
        )]
        .into(),
        ..Default::default()
    };

    // The seed determines both signing keys before either call reaches a validator.
    let mut reserved = BTreeSet::new();
    let mut signed = Vec::new();
    for nonce in 0..2 {
        let tx = wallet.payment(payment(args.chain_id, nonce), 1, nonce, |r| {
            reserved.insert(r.position)
        })?;
        signed.push(tx.encode_2718());
    }

    // The demo discards its vote journal at exit. Never reuse the tree,
    // even when the next run has the same handshake key.
    let key = wots::IdentityKey::from_seed(args.seed);
    let name = key.public_key();
    let votes = Secret::new(rand::random());
    let roots =
        wots::roots::<wots::ShortTree>(&votes, args.chain_id, &name, Epoch::zero(), &Sequential);
    let preset = WotsCPreset::<wots::ShortTree>::new(key.clone(), Some(votes));

    // The genesis registry supplies the voting name and lookup credentials.
    let listen = (Ipv4Addr::LOCALHOST, args.port.get()).into();
    let mut peer = ValidatorPeer::symmetric(name.clone(), listen);
    peer.voting_roots = Some(Bytes::copy_from_slice(&roots.encode()));
    let peers = Map::try_from([(name.clone(), peer)]).expect("one validator");
    let policy = AdminValidatorPolicy::new(wallet.address(), peers).with_wots::<wots::ShortTree>();
    let cache = CacheRef::new(NZU16!(4096), NZUsize!(1024));
    let (sink, mut finalized) = ChannelSink::new();
    let mut built = EvmNode::builder(config.clone(), preset.clone(), policy, Sequential)
        .with_sink(sink)
        .build_components(&context, cache.clone())
        .await?;

    // Use the application's full genesis, including the registry and system contracts.
    let genesis = built.application.genesis().await;
    #[cfg(feature = "exoware")]
    let alloc = built.application.genesis_alloc().clone();

    // Use authenticated lookup even on loopback. This committee has no remote peers.
    let (transport, entry) = wots::transport(
        name,
        key,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Sequential,
    );
    let sizes = NetworkLimits::new::<WotsCPreset<wots::ShortTree>>(1, built.limits)?;
    let mut p2p = lookup::Config::local(
        transport,
        P2P_NAMESPACE,
        listen,
        NZUsize!(1),
        sizes.max_message_size(),
        NZUsize!(1024),
    );
    p2p.tracked_peer_sets = NZUsize!(PEER_HISTORY);
    let (mut network, oracle) = lookup::Network::new(context.child("peers"), p2p);
    let quota = Quota::per_second(NZU32!(100_000)).allow_burst(NZU32!(128));
    let channels = ValidatorNetwork::register(
        |id| {
            let max_size = sizes.channel(id);
            let capacity = std::num::NonZeroUsize::new((64 << 20) / max_size as usize)
                .unwrap_or(std::num::NonZeroUsize::MIN);
            network.register_bounded(id, quota, max_size, capacity)
        },
        oracle.clone(),
        oracle.clone(),
        Some(lookup_peers(oracle, entry)),
    );
    let _peers = network.start();
    let (node, mut engine) = Box::pin(start_validator(
        context.child("validator"),
        &config,
        &preset,
        built,
        cache,
        channels,
        OrchestratorConfig::default(),
        Sequential,
    ))
    .await?;

    // The driver opens the databases asynchronously. Wait for its initial roster
    // before timing either request.
    let startup = context.current() + Duration::from_secs(30);
    while node.routes().is_none() {
        select! {
            _ = &mut engine => bail!("validator stopped during startup"),
            _ = context.sleep_until(startup) => bail!("validator startup timed out"),
            _ = context.sleep(Duration::from_millis(1)) => {},
        }
    }
    #[cfg(feature = "exoware")]
    let history = exoware::History::open(
        &args.store_url,
        args.chain_id,
        &genesis.header,
        &alloc,
        Local(node),
    )
    .await?;

    // Submit the successor as soon as the validator accepts the opening.
    // Both payments can land in one block.
    let mut pending = VecDeque::new();
    for raw in signed {
        let sent = context.current();
        #[cfg(feature = "exoware")]
        let hash = history.submit(&raw).await?;
        #[cfg(not(feature = "exoware"))]
        let hash = node.submit_raw_tx(raw.clone()).await?;
        let ack = context.current().duration_since(sent)?;
        ensure!(hash == keccak256(&raw), "wrong transaction acknowledgement");
        pending.push_back((raw, hash, sent, ack));
    }

    // Publish every height in order, including empty blocks with system writes.
    let mut head = (0, genesis.eth_hash());
    let mut credited = U256::ZERO;
    while let Some(&(_, hash, sent, _)) = pending.front() {
        let deadline = sent + Duration::from_secs(30);
        let blocks = select! {
            _ = &mut engine => bail!("validator stopped before finalization"),
            _ = context.sleep_until(deadline) => bail!("timed out waiting for {hash}"),
            blocks = next_blocks(&mut finalized, &mut head) => blocks?,
        };
        #[cfg(feature = "exoware")]
        let publication = history.publish(&blocks).await?;

        // Balances are end-of-block values. Each receipt has its own index.
        for block in blocks.iter().filter(|b| !b.transactions.is_empty()) {
            let count = block.transactions.len();
            ensure!(
                block.receipts.len() == count && block.senders.len() == count,
                "incomplete block"
            );
            credited += U256::from(AMOUNT) * U256::from(count);
            let balance = block
                .diff
                .accounts
                .iter()
                .find(|a| a.address == BOB && a.exists)
                .context("missing recipient credit")?
                .balance;
            ensure!(balance == credited, "wrong recipient balance");
            for (index, actual) in block.transactions.iter().enumerate() {
                let (raw, hash, sent, ack) = pending.pop_front().context("unexpected payment")?;
                ensure!(
                    *actual == raw && block.senders[index] == wallet.address(),
                    "unexpected finalized transaction"
                );
                ensure!(block.receipts[index].status, "payment failed");
                let applied = block.finalized_at.duration_since(sent)?;
                println!(
                    "block {}  payment {hash}  recipient {BOB}  balance {balance} wei  ack_after_us={}  finalized_after_us={}",
                    block.number(),
                    ack.as_micros(),
                    applied.as_micros()
                );
                #[cfg(feature = "exoware")]
                {
                    let visible = history.check(block, index, hash, balance).await?;
                    println!(
                        "blocks={}  commit_us={}  committed_after_us={}  receipt_after_us={}",
                        blocks.len(),
                        publication.elapsed.as_micros(),
                        publication.committed_at.duration_since(sent)?.as_micros(),
                        visible.duration_since(sent)?.as_micros()
                    );
                }
            }
        }
    }
    Ok(())
}

fn payment(chain_id: u64, nonce: u64) -> TxAaNative {
    TxAaNative {
        chain_id,
        sender: Address::ZERO,
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 0,
        nonce,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 2,
        gas_limit: 2_000_000,
        to: TxKind::Call(BOB),
        value: U256::from(AMOUNT),
        data: Bytes::new(),
        access_list: Default::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: Vec::new(),
    }
}

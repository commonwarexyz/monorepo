//! A disposable chain with one FN-DSA validator and a fresh WOTS+C wallet.

#[cfg(feature = "exoware")]
mod exoware;

use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use anyhow::{Context as _, Result, bail, ensure};
use clap::Parser;
use commonware_cryptography::{Secret, Signer as _};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_evm::{
    ChannelSink, EvmConfig, EvmNode, FinalizedBlock, FnDsa512Preset, GenesisAccount, MempoolError,
    MempoolHandle, OrchestratorConfig, OutboxEvent, ValidatorNetwork,
    consensus::start_validator,
    lookup_peers, max_p2p_message_size,
    rules::{
        AaAuthMode, AdminValidatorPolicy, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, PEER_HISTORY,
        TxAaNative, ValidatorPeer, aa::wots::wallet::Wallet,
    },
    state::PreloadedDb,
    types::P2P_NAMESPACE,
};
use commonware_glue::stateful::Application as _;
use commonware_macros::select;
use commonware_p2p::authenticated::lookup;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, tokio as runtime,
};
use commonware_utils::{NZU16, NZU32, NZUsize, ordered::Map, sync::Mutex};
use std::{collections::BTreeSet, net::Ipv4Addr, num::NonZeroU16, sync::Arc, time::Duration};

const BOB: Address = Address::repeat_byte(0x22);
const AMOUNT: u64 = 17;

#[derive(Parser)]
#[command(about = "Finalize two WOTS+C payments on a local Commonware EVM chain")]
struct Args {
    /// Local validator seed. Each invocation generates a separate wallet.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long, default_value_t = DEFAULT_CHAIN_ID)]
    chain_id: u64,
    /// Loopback port for authenticated validator traffic.
    #[arg(long, default_value_t = NZU16!(8228))]
    port: NonZeroU16,
    /// Exoware Store or simulator endpoint.
    #[cfg(feature = "exoware")]
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    store_url: String,
}

// The example keeps a complete snapshot for its single local submitter.
// A larger host can load just the accounts and keys needed for admission.
#[derive(Clone)]
struct Local {
    pool: MempoolHandle,
    snapshot: Arc<Mutex<(PreloadedDb, u64)>>,
}

impl Local {
    fn submit(&self, raw: Bytes) -> Result<B256, MempoolError> {
        let view = self.snapshot.lock();
        let (state, timestamp) = &*view;
        self.pool.submit_raw_tx_with_db(raw, state, *timestamp)
    }

    fn apply_and_read_balance(&self, block: &FinalizedBlock, recipient: Address) -> U256 {
        let mut view = self.snapshot.lock();
        let (state, timestamp) = &mut *view;
        state.apply_diff(&block.diff);
        *timestamp = block.header.timestamp;
        state
            .accounts
            .get(&recipient)
            .copied()
            .flatten()
            .map_or(U256::ZERO, |a| a.balance)
    }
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
    let mut reserved = BTreeSet::new();
    let config = EvmConfig {
        chain_id: args.chain_id,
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

    // The genesis registry supplies both the voting name and the lookup credentials.
    let key = PrivateKey::<FnDsa512>::from_seed(args.seed);
    let name = key.public_key();
    let preset = FnDsa512Preset::new(key);
    let listen = (Ipv4Addr::LOCALHOST, args.port.get()).into();
    let peer = ValidatorPeer::symmetric(name.clone(), listen);
    let peers = Map::try_from([(name, peer)]).expect("one validator");
    let policy = AdminValidatorPolicy::new(wallet.address(), peers);
    let cache = CacheRef::new(NZU16!(4096), NZUsize!(1024));
    let (sink, mut finalized) = ChannelSink::new();
    let mut built = EvmNode::builder(config.clone(), preset.clone(), policy, Sequential)
        .with_sink(sink)
        .build_components(&context, cache.clone())
        .await?;

    // Use the application's full genesis, including the registry and system contracts.
    let genesis = built.application.genesis().await;
    let alloc = built.application.genesis_alloc();
    let local = Local {
        pool: built.mempool.clone(),
        snapshot: Arc::new(Mutex::new((
            PreloadedDb::from_genesis_alloc(alloc, Default::default()),
            genesis.header.timestamp,
        ))),
    };
    #[cfg(feature = "exoware")]
    let history = exoware::History::open(
        &args.store_url,
        args.chain_id,
        &genesis.header,
        alloc,
        local.clone(),
    )
    .await?;

    // Use authenticated lookup even on loopback. This committee has no remote peers.
    let (transport, entry) =
        preset.p2p_transport(Duration::from_secs(30), Duration::from_secs(60), Sequential);
    let mut p2p = lookup::Config::local(
        transport,
        P2P_NAMESPACE,
        listen,
        NZUsize!(1),
        max_p2p_message_size::<FnDsa512Preset>(1, built.limits)?,
        NZUsize!(1024),
    );
    p2p.tracked_peer_sets = NZUsize!(PEER_HISTORY);
    let (mut network, oracle) = lookup::Network::new(context.child("peers"), p2p);
    let quota = Quota::per_second(NZU32!(100_000));
    let channels = ValidatorNetwork::register(
        |id| network.register(id, quota),
        oracle.clone(),
        oracle.clone(),
        Some(lookup_peers(oracle, entry)),
    );
    let _peers = network.start();
    let (_node, mut engine) = start_validator(
        context.child("validator"),
        &config,
        &preset,
        built,
        cache,
        channels,
        OrchestratorConfig::default(),
        Sequential,
    )
    .await?;

    // The first payment opens lane zero. Its successor is at position eight.
    let (mut height, mut parent) = (0, genesis.eth_hash());
    for nonce in 0..2 {
        let tx = wallet.payment(payment(args.chain_id), 1, 0, nonce, |r| {
            reserved.insert((r.generation, r.position))
        })?;
        let raw = tx.encode_2718();
        #[cfg(feature = "exoware")]
        let hash = history.submit(&raw).await?;
        #[cfg(not(feature = "exoware"))]
        let hash = local.submit(raw.clone())?;
        ensure!(hash == keccak256(&raw), "wrong transaction acknowledgement");

        // Advance the local snapshot and the index only through consecutive finalized blocks.
        let deadline = context.current() + Duration::from_secs(30);
        loop {
            let event = select! {
                _ = &mut engine => bail!("validator stopped before finalization"),
                _ = context.sleep_until(deadline) => bail!("timed out waiting for {hash}"),
                event = finalized.recv() => event.context("finalized block channel closed")?,
            };
            let OutboxEvent::Block(block) = event else {
                bail!("gap in finalized history after block {height}");
            };
            ensure!(
                block.number() == height + 1 && block.header.parent_hash == parent,
                "disconnected block {}",
                block.number()
            );
            (height, parent) = (block.number(), block.hash);
            let balance = local.apply_and_read_balance(&block, BOB);
            #[cfg(feature = "exoware")]
            history.publish(&block).await?;
            if block.transactions.is_empty() {
                continue;
            }

            // The receipt, sender and recipient balance must agree on this payment.
            ensure!(
                block.transactions == [raw] && block.senders == [wallet.address()],
                "unexpected finalized transaction"
            );
            ensure!(
                block.receipts.len() == 1 && block.receipts[0].status,
                "payment failed"
            );
            ensure!(
                balance == U256::from(AMOUNT * (nonce + 1)),
                "wrong recipient balance"
            );
            #[cfg(feature = "exoware")]
            history.check(&block, hash, balance).await?;
            println!("block {height}  payment {hash}  recipient {BOB}  balance {balance} wei");
            break;
        }
    }
    Ok(())
}

fn payment(chain_id: u64) -> TxAaNative {
    TxAaNative {
        chain_id,
        sender: Address::ZERO,
        auth_mode: AaAuthMode::WotsC as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: u128::from(DEFAULT_BASE_FEE) * 2,
        gas_limit: 600_000,
        to: TxKind::Call(BOB),
        value: U256::from(AMOUNT),
        data: Bytes::new(),
        access_list: Default::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: Vec::new(),
    }
}

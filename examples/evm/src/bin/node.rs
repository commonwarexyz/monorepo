//! Thin CLI example demonstrating the composable `commonware-evm` library API.

use clap::Parser;
use commonware_cryptography::Signer as _;
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_evm::{
    EvmConfig, EvmNode, FnDsa512Preset, NoopSink,
    rules::{AdminValidatorPolicy, FeePolicy},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, buffer::paged::CacheRef, tokio as cw_tokio};
use commonware_utils::{NZU16, NZUsize, ordered::Set};

#[derive(Debug, Parser)]
#[command(
    name = "commonware-evm-node",
    about = "Thin CLI runner for commonware-evm"
)]
struct Args {
    /// Deterministic validator key seed (for local development).
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// EVM chain ID.
    #[arg(long, default_value_t = commonware_evm::rules::DEFAULT_CHAIN_ID)]
    chain_id: u64,
}

fn main() {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let runner = cw_tokio::Runner::default();
    runner.start(|context| async move {
        let signer = PrivateKey::<FnDsa512>::from_seed(args.seed);
        let pk = signer.public_key();
        let validators = Set::try_from(vec![pk]).expect("single validator set");
        let mut config = EvmConfig::new(validators);
        config.chain_id = args.chain_id;

        let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(256));

        let built = EvmNode::builder(
            config,
            FnDsa512Preset::new(signer),
            AdminValidatorPolicy::new(alloy_primitives::Address::ZERO),
            Sequential,
        )
        .with_fee_policy(FeePolicy::Eip1559CoinbaseEndOfBlock)
        .with_sink(NoopSink)
        .build_components(&context, page_cache)
        .expect("valid validator configuration");

        tracing::info!(
            chain_id = args.chain_id,
            pending_txs = built.mempool.pool_status().0,
            "commonware-evm validator components initialized (FN-DSA-512 + ML-KEM-768 + 3-QMDB)"
        );
    });
}

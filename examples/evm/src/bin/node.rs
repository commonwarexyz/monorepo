//! Thin CLI example demonstrating the composable `commonware-evm` library API.

use alloy_primitives::{B256, Bytes};
use clap::Parser;
use commonware_codec::Encode as _;
use commonware_cryptography::Signer as _;
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_evm::{
    EvmConfig, EvmNode, FnDsa512Preset, NoopSink,
    rules::{AdminValidatorPolicy, BootstrapKey, BootstrapSpec, FeePolicy, KeyType, ValidatorPeer},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, buffer::paged::CacheRef, tokio as cw_tokio};
use commonware_utils::{NZU16, NZUsize, ordered::Map};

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

        // The admin can activate its keys in its first validator update.
        let admin_spec = BootstrapSpec {
            salt: B256::ZERO,
            threshold: 1,
            keys: vec![BootstrapKey {
                key_type: KeyType::FnDsa512Draft as u8,
                weight: 1,
                pubkey: Bytes::copy_from_slice(&pk.encode()),
            }],
        };
        let peer = ValidatorPeer::symmetric(pk.clone(), ([127, 0, 0, 1], 8228).into());
        let validators = Map::try_from([(pk, peer)]).expect("single validator");
        let config = EvmConfig {
            chain_id: args.chain_id,
            ..Default::default()
        };

        let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(256));

        let built = EvmNode::builder(
            config,
            FnDsa512Preset::new(signer),
            AdminValidatorPolicy::from_bootstrap_spec(&admin_spec, validators),
            Sequential,
        )
        .with_fee_policy(FeePolicy::Eip1559CoinbaseEndOfBlock)
        .with_sink(NoopSink)
        .build_components(&context, page_cache)
        .await
        .expect("valid validator configuration");

        tracing::info!(
            chain_id = args.chain_id,
            pq_admin = %admin_spec.compute_address(),
            pending_txs = built.mempool.pool_status().0,
            "commonware-evm validator components initialized (FN-DSA-512 + ML-KEM-768 + 3-QMDB)"
        );
    });
}

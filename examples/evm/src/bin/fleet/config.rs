//! Disposable fleet keys. Each host receives only its own signing secrets.
//! The first leader also receives the seed for the prefunded payment accounts.

use super::{activity::Activity, workload::Workload};
use alloy_primitives::{Address, hex};
use clap::Args;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{Hasher as _, Secret, Signer as _};
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_wots_c::consensus::EpochRoots;
use commonware_deployer::aws::{Config, InstanceConfig, MonitoringConfig, PortConfig};
use commonware_evm::{
    BlockLimits,
    consensus::wots::{self, Committee, Identity, IdentityKey},
    rules::{DEFAULT_CHAIN_ID, aa::wots::wallet::Wallet},
};
use commonware_parallel::{Rayon, Strategy, rayon::ThreadPoolBuilder};
use commonware_utils::{NZU16, NZUsize};
use serde::{Deserialize, Serialize};
use std::{env, fs, num::NonZeroU16, path::PathBuf};

pub const PORT: u16 = 8228;
pub const LEADER: usize = 1;

#[derive(Args)]
pub struct Generate {
    /// New directory for the deployment manifest and private host files.
    #[arg(long)]
    output: PathBuf,
    /// Unique deployer tag.
    #[arg(long)]
    tag: String,
    #[arg(long, default_value = "us-east-1")]
    region: String,
    #[arg(long, default_value = "c8a.4xlarge")]
    instance: String,
    #[arg(long, default_value_t = 4)]
    validators: usize,
    #[arg(long, default_value_t = 6)]
    epochs: usize,
    /// Number of independently funded wallets.
    #[arg(long)]
    wallets: Option<usize>,
    /// One independently signed transfer or order per transaction.
    #[arg(long, value_enum, default_value = "transfer")]
    workload: Workload,
    /// Number of transactions per wallet, including the opening.
    #[arg(long, default_value_t = 32, conflicts_with = "activity")]
    rounds: usize,
    /// Ordered wallet and destination pairs. Each wallet opens once before replay.
    #[arg(long)]
    activity: Option<PathBuf>,
    /// Maximum outstanding requests across all wallets during replay.
    #[arg(long, default_value_t = 65_536, requires = "activity")]
    window: usize,
    /// Block gas budget. The workload defaults target an 8 MB encoded block.
    #[arg(long)]
    block_gas_limit: Option<u64>,
    /// Gas per new state byte. Use zero for Osaka pricing.
    #[arg(long, default_value_t = commonware_evm::rules::evm::STATE_GAS_PER_BYTE)]
    state_gas_per_byte: u16,
    #[arg(long, default_value_t = 10)]
    workers: usize,
    /// Decoded parent keys and values retained between blocks, in MiB.
    #[arg(long, default_value_t = 256)]
    state_cache_mib: u16,
    /// Page cache shared by state and consensus journals on each validator, in MiB.
    #[arg(long, default_value_t = NZU16!(2048))]
    page_cache_mib: NonZeroU16,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub key: String,
    roots: Vec<String>,
}

impl Peer {
    pub fn identity(&self) -> Identity {
        Identity::decode(Copying(&hex::decode(&self.key).unwrap())).expect("SLH-DSA identity")
    }
}

#[derive(Serialize, Deserialize)]
pub struct Settings {
    pub tag: String,
    pub key: String,
    pub votes: String,
    pub peers: Vec<Peer>,
    pub wallets: Vec<String>,
    pub load_seed: Option<String>,
    pub workload: Workload,
    pub rounds: usize,
    pub activity: Option<Activity>,
    pub block_gas_limit: u64,
    pub state_gas_per_byte: u16,
    pub workers: usize,
    pub state_cache_mib: u16,
    pub page_cache_mib: NonZeroU16,
}

impl Settings {
    pub fn schedule(&self) -> Vec<Committee> {
        (0..self.peers[0].roots.len())
            .map(|i| {
                let roster = self
                    .peers
                    .iter()
                    .map(|p| {
                        let roots = EpochRoots::decode(Copying(&hex::decode(&p.roots[i]).unwrap()))
                            .expect("epoch roots");
                        (p.identity(), roots)
                    })
                    .collect::<Vec<_>>();
                Committee::try_from(roster).expect("unique validator names and roots")
            })
            .collect()
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.wallets
            .iter()
            .map(|s| s.parse().expect("wallet address"))
            .collect()
    }
}

pub fn secret(encoded: &str) -> Secret<[u8; 32]> {
    Secret::new(hex::decode_to_array(encoded).expect("32-byte secret"))
}

pub fn wallet(seed: &Secret<[u8; 32]>, index: usize) -> Wallet {
    let secret = seed.expose(|s| {
        Keccak256::hash(&[
            b"_COMMONWARE_EVM_FLEET_WALLET",
            s,
            &(index as u64).to_be_bytes(),
        ])
    });
    Wallet::native(&Secret::new(secret.0), DEFAULT_CHAIN_ID)
}

impl Generate {
    pub fn write(self) {
        let (wallets, block_gas_limit) = match self.workload {
            Workload::Transfer => (100_000, 3_112_425_000),
            Workload::Clob => (50_000, 3_047_520_000),
        };
        let activity = self.activity.map(|path| {
            Activity::load(
                self.workload,
                &fs::read(path).expect("read activity"),
                self.window,
            )
        });
        let wallets = self
            .wallets
            .unwrap_or_else(|| activity.as_ref().map_or(wallets, |a| a.wallets));
        if let Some(trace) = &activity {
            assert_eq!(
                wallets, trace.wallets,
                "activity must use every funded wallet"
            );
        }
        let block_gas_limit = self.block_gas_limit.unwrap_or(block_gas_limit);
        assert!((4..=256).contains(&self.validators));
        assert!(self.epochs >= 2 && wallets > 0 && self.rounds >= 2);
        assert!(self.workers > 0 && block_gas_limit >= super::load::OPEN_GAS);
        BlockLimits::new(block_gas_limit).expect("supported block gas budget");
        assert!(
            !self.tag.is_empty()
                && self
                    .tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        fs::create_dir(&self.output).expect("new deployment directory");
        let dir = self.output.canonicalize().unwrap();
        let binary = env::current_exe().unwrap();
        let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

        // Sort the SLH-DSA names exactly as Simplex does before assigning the first term.
        let mut keys = (0..self.validators)
            .map(|_| {
                let bytes = rand::random::<[u8; 48]>();
                let signer = IdentityKey::decode(Copying(bytes.as_slice())).expect("SLH-DSA seed");
                (signer, Secret::new(rand::random::<[u8; 32]>()))
            })
            .collect::<Vec<_>>();
        keys.sort_by_key(|(key, _)| key.public_key());
        let mut peers = Vec::new();
        for (i, (key, votes)) in keys.iter().enumerate() {
            let name = key.public_key();
            let roots = (0..self.epochs)
                .map(|e| {
                    hex::encode(wots::roots(votes, &name, Epoch::new(e as u64), &pool).encode())
                })
                .collect();
            peers.push(Peer {
                name: format!("validator-{i}"),
                key: hex::encode(name.encode()),
                roots,
            });
        }

        // Share only the resulting addresses with the other voters.
        let seed = Secret::new(rand::random::<[u8; 32]>());
        let wallets = pool.map_collect_vec(0..wallets, |i| wallet(&seed, i).address().to_string());
        // Only the load generator needs the individual requests.
        let mut activity = activity;
        let mut rows = activity.as_mut().and_then(|trace| trace.rows.take());
        let mut instances = Vec::new();
        for (i, (key, votes)) in keys.iter().enumerate() {
            let name = peers[i].name.clone();
            let config = dir.join(format!("{name}.yaml"));
            let mut settings = Settings {
                tag: format!("{}-{}", self.tag, peers[0].key),
                key: hex::encode(key.encode()),
                votes: votes.expose(|key| hex::encode(key)),
                peers: peers.clone(),
                wallets: wallets.clone(),
                load_seed: (i == LEADER).then(|| seed.expose(|key| hex::encode(key))),
                workload: self.workload,
                rounds: self.rounds,
                activity: activity.clone(),
                block_gas_limit,
                state_gas_per_byte: self.state_gas_per_byte,
                workers: self.workers,
                state_cache_mib: self.state_cache_mib,
                page_cache_mib: self.page_cache_mib,
            };
            if i == LEADER
                && let Some(trace) = &mut settings.activity
            {
                trace.rows = rows.take();
            }
            fs::write(&config, serde_yaml::to_string(&settings).unwrap()).unwrap();
            instances.push(InstanceConfig {
                name,
                region: self.region.clone(),
                availability_zone_group: Some("evm".into()),
                instance_type: self.instance.clone(),
                storage_size: 48,
                storage_class: "gp3".into(),
                storage_iops: Some(8_000),
                storage_throughput: Some(500),
                bandwidth_weighting: Default::default(),
                profiling: false,
                binary: binary.display().to_string(),
                config: config.display().to_string(),
            });
        }

        // Only the authenticated validator port is reachable outside the monitoring VPC.
        let dashboard = dir.join("dashboard.json");
        fs::write(&dashboard, r#"{"title":"EVM validators","panels":[]}"#).unwrap();
        let config = Config {
            tag: self.tag,
            monitoring: MonitoringConfig {
                instance_type: "c7a.2xlarge".into(),
                storage_size: 32,
                storage_class: "gp3".into(),
                storage_iops: None,
                storage_throughput: None,
                bandwidth_weighting: Default::default(),
                dashboard: dashboard.display().to_string(),
            },
            instances,
            ports: vec![PortConfig {
                protocol: "tcp".into(),
                port: PORT,
                cidr: "0.0.0.0/0".into(),
            }],
        };
        fs::write(
            dir.join("config.yaml"),
            serde_yaml::to_string(&config).unwrap(),
        )
        .unwrap();
    }
}

//! Disposable fleet keys. Each host receives only its own signing secrets.
//! Only the host running the generator receives the payment seed and activity rows.

use super::{activity::Activity, service::Service, workload::Workload};
use alloy_primitives::{Address, hex};
use clap::Args;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_consensus::types::Epoch;
use commonware_cryptography::{Hasher as _, Secret, Signer as _};
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_wots_c::consensus::EpochConfig;
use commonware_deployer::aws::{Config, InstanceConfig, MonitoringConfig, PortConfig};
use commonware_evm::{
    BlockLimits,
    consensus::wots::{self, Identity, IdentityKey},
    rules::{DEFAULT_CHAIN_ID, aa::wots::wallet::Wallet},
};
use commonware_parallel::{Rayon, Strategy, rayon::ThreadPoolBuilder};
use commonware_utils::{NZU16, NZUsize};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    num::{NonZeroU16, NonZeroUsize},
    path::PathBuf,
};

pub const PORT: u16 = 8228;
pub const LEADER: usize = 1;
pub const GENERATOR: &str = "generator";

const MAX_BLOCKS: u64 = wots::EPOCH_LENGTH;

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
    /// Blocks between voting tree changes. Short epochs exercise handoffs.
    #[arg(long, default_value_t = MAX_BLOCKS, value_parser = clap::value_parser!(u64).range(2..=MAX_BLOCKS))]
    blocks_per_epoch: u64,
    /// Serve client transactions with the admin, funded addresses and relays in this file.
    #[arg(long, conflicts_with_all = ["activity", "wallets", "workload", "rounds"])]
    serve: Option<PathBuf>,
    /// Have the separate generator verify signatures before sending each batch.
    #[arg(long, conflicts_with = "serve")]
    trusted_relay: bool,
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
    /// Outstanding calls per replay wallet. Defaults to the mempool's sender limit.
    #[arg(long, requires = "activity")]
    max_txs_per_sender: Option<NonZeroUsize>,
    /// Block gas budget. The workload defaults target an 8 MB encoded block.
    #[arg(long)]
    block_gas_limit: Option<u64>,
    /// Gas per new state byte. Use zero for Osaka pricing.
    #[arg(long, default_value_t = commonware_evm::rules::evm::STATE_GAS_PER_BYTE)]
    state_gas_per_byte: u16,
    /// Require transactions to declare additional accounts and persistent storage slots.
    #[arg(long)]
    require_access_lists: bool,
    /// How many proposals the stable leader can issue beyond the current view.
    #[arg(long, default_value_t = 3)]
    optimistic_views: u8,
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
    /// Public roots for epoch zero. Validators publish all subsequent sets on chain.
    pub roots: Option<String>,
}

impl Peer {
    pub fn identity(&self) -> Identity {
        Identity::decode(Copying(&hex::decode(&self.key).unwrap())).expect("SLH-DSA identity")
    }
}

#[derive(Serialize, Deserialize)]
pub enum Role {
    Validator {
        votes: String,
        generator: Option<String>,
    },
    Generator {
        wallet_seed: String,
    },
}

#[derive(Serialize, Deserialize)]
pub struct Settings {
    pub tag: String,
    pub key: String,
    pub role: Role,
    #[serde(default)]
    pub trusted_relay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<Service>,
    pub peers: Vec<Peer>,
    pub wallets: Vec<String>,
    pub workload: Workload,
    pub rounds: usize,
    pub activity: Option<Activity>,
    pub block_gas_limit: u64,
    pub state_gas_per_byte: u16,
    pub require_access_lists: bool,
    pub optimistic_views: u8,
    pub blocks_per_epoch: u64,
    pub workers: usize,
    pub state_cache_mib: u16,
    pub page_cache_mib: NonZeroU16,
}

impl Settings {
    pub fn votes(&self) -> Secret<[u8; 32]> {
        let Role::Validator { votes, .. } = &self.role else {
            panic!("a generator cannot vote")
        };
        secret(votes)
    }

    pub fn addresses(&self) -> Vec<Address> {
        if let Some(service) = &self.service {
            return service.funded.clone();
        }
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
        if self.blocks_per_epoch <= wots::SHORT_EPOCH_LENGTH {
            self.generate::<wots::ShortTree>();
        } else {
            self.generate::<wots::VoteTree>();
        }
    }

    fn generate<E: EpochConfig>(self) {
        let (wallets, block_gas_limit) = match self.workload {
            Workload::Transfer => (100_000, 3_112_425_000),
            Workload::Clob => (50_000, 3_047_520_000),
        };
        let service = self.serve.map(|path| {
            let config: Service = serde_yaml::from_slice(&fs::read(path).expect("service file"))
                .expect("service config");
            config.validate(self.validators);
            config
        });
        let activity = self.activity.map(|path| {
            Activity::load(
                self.workload,
                &fs::read(path).expect("read activity"),
                self.window,
                self.max_txs_per_sender,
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
        assert!(wallets > 0 && self.rounds >= 2);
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
        keys.sort_by_key(|(key, ..)| key.public_key());
        let mut peers = Vec::new();
        for (i, (key, votes)) in keys.iter().enumerate() {
            let name = key.public_key();
            let roots = hex::encode(
                wots::roots::<E>(votes, DEFAULT_CHAIN_ID, &name, Epoch::zero(), &pool).encode(),
            );
            peers.push(Peer {
                name: format!("validator-{i}"),
                key: hex::encode(name.encode()),
                roots: Some(roots),
            });
        }

        // Validators need the addresses to fund at genesis.
        let seed = Secret::new(rand::random::<[u8; 32]>());
        let wallets = if service.is_some() {
            Vec::new()
        } else {
            pool.map_collect_vec(0..wallets, |i| wallet(&seed, i).address().to_string())
        };

        // Only the load generator needs the individual requests.
        let mut activity = activity;
        let mut rows = activity.as_mut().and_then(|trace| trace.rows.take());

        // The generator has a stream identity and no voting credentials.
        // Its public key is pinned only by the stable leader.
        let generator = service.is_none().then(|| {
            IdentityKey::decode(Copying(rand::random::<[u8; 48]>().as_slice()))
                .expect("generator identity")
        });
        let mut instances = Vec::new();
        let hosts = keys.iter().enumerate().map(|(i, (key, votes))| {
            let role = Role::Validator {
                votes: votes.expose(|key| hex::encode(key)),
                generator: generator
                    .as_ref()
                    .filter(|_| i == LEADER)
                    .map(|g| hex::encode(g.public_key().encode())),
            };
            (peers[i].name.clone(), key, role)
        });
        let client = generator.as_ref().map(|key| {
            let role = Role::Generator {
                wallet_seed: seed.expose(|key| hex::encode(key)),
            };
            (GENERATOR.into(), key, role)
        });
        for (name, key, role) in hosts.chain(client) {
            let config = dir.join(format!("{name}.yaml"));
            let trusted_relay = self.trusted_relay
                && !matches!(
                    &role,
                    Role::Validator {
                        generator: None,
                        ..
                    }
                );
            let mut settings = Settings {
                tag: format!("{}-{}", self.tag, peers[0].key),
                key: hex::encode(key.encode()),
                role,
                trusted_relay,
                service: service.clone(),
                peers: peers.clone(),
                wallets: wallets.clone(),
                workload: self.workload,
                rounds: self.rounds,
                activity: activity.clone(),
                block_gas_limit,
                state_gas_per_byte: self.state_gas_per_byte,
                require_access_lists: self.require_access_lists,
                optimistic_views: self.optimistic_views,
                blocks_per_epoch: self.blocks_per_epoch,
                workers: self.workers,
                state_cache_mib: self.state_cache_mib,
                page_cache_mib: self.page_cache_mib,
            };
            if matches!(settings.role, Role::Generator { .. })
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

        // Only the authenticated stream port is reachable outside the monitoring VPC.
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

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    #[test]
    fn trusted_relay_requires_the_external_generator() {
        let generate = ["fleet", "generate", "--output", "pilot", "--tag", "pilot"];
        let mut trusted = generate.to_vec();
        trusted.push("--trusted-relay");
        assert!(crate::Args::try_parse_from(trusted.iter().copied()).is_ok());
        trusted.extend(["--serve", "service.yaml"]);
        assert!(crate::Args::try_parse_from(trusted).is_err());
    }
}

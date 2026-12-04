//! Local and remote `commonware-deployer` cluster bundle generation and runtime
//! configuration schemas (modeled on Constantinople's `bin/deploy` pattern).
//!
//! # Local Mode (`--peers`)
//! Generates `validator-*.yaml`, optional `secondary-0.yaml` (Secondary Indexer),
//! `exoware.yaml` (local RocksDB simulator), `rpc.yaml` (standalone JSON-RPC),
//! `peers.yaml`, and prints an `mprocs` invocation to launch the entire cluster.
//!
//! # Remote Mode (`commonware-deployer` + `--hosts`)
//! Generates per-instance YAML configs, copies `dashboard.json`, and emits a
//! `commonware_deployer::aws::Config` (`config.yaml`) ready for:
//! ```bash
//! deployer aws create --config config.yaml
//! ```
//! Each EC2 instance launches `/home/ubuntu/binary --hosts=/home/ubuntu/hosts.yaml --config=/home/ubuntu/config.conf`
//! and exposes Prometheus metrics on `:9090/metrics`.

use crate::types::{
    DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_BLOCKS_PER_EPOCH, DEFAULT_CHAIN_ID, DEFAULT_TERM_LENGTH,
    SHARING_MODE, derive_address,
};
use alloy_primitives::Address;
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _};
use commonware_cryptography::{
    Sha256, Signer as _,
    bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{group::Share, variant::MinSig},
    },
};
use commonware_cryptography_curve25519::signing as curve25519;

fn signing_key_from_seed(seed: u64) -> curve25519::SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    curve25519::SigningKey::decode(Copying(bytes.as_slice())).expect("32-byte ed25519 seed")
}
use commonware_deployer::aws::{
    BandwidthWeighting, Config as DeployerConfig, Hosts, InstanceConfig, METRICS_PORT,
    MonitoringConfig, PortConfig,
};
use commonware_glue::dkg::types::{EpochInfo, EpochOutcome};
use commonware_utils::{N3f1, TestRng, ordered::Set, sequence::Unit};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

/// Embedded default Grafana dashboard provisioned on the `commonware-deployer`
/// monitoring instance.
pub const DEFAULT_DASHBOARD_JSON: &str = include_str!("../dashboard.json");

/// Default P2P listen port on remote EC2 instances.
pub const DEFAULT_REMOTE_P2P_PORT: u16 = 3000;
/// Default private mempool HTTP ingress port on remote validators.
pub const DEFAULT_REMOTE_MEMPOOL_PORT: u16 = 8080;
/// Default Exoware simulator port.
pub const DEFAULT_EXOWARE_PORT: u16 = 8090;
/// Default standalone Ethereum JSON-RPC HTTP port.
pub const DEFAULT_RPC_PORT: u16 = 8545;

/// Identity entry shared across all nodes in a cluster so P2P discovery agrees
/// on the exact primary and secondary peer sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKey {
    pub name: String,
    pub public_key_hex: String,
}

/// Role-specific runtime parameters for a single deployed `commonware-evm` instance.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeploymentRole {
    /// Primary voting validator running erasure-coded Simplex + DKG + closed mempool.
    Validator {
        private_key_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch0_share_hex: Option<String>,
        p2p_port: u16,
        /// Optional private local HTTP mempool ingress port (never gossiped).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mempool_http_port: Option<u16>,
    },
    /// Non-voting Secondary Indexer (Constantinople pattern) publishing finalized
    /// blocks atomically to Exoware Store.
    SecondaryIndexer {
        private_key_hex: String,
        p2p_port: u16,
        /// Explicit external Exoware Store URL (e.g. production endpoint).
        /// When omitted, resolved from `exoware_host` + `exoware_port` via `hosts.yaml`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exoware_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exoware_api_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exoware_host: Option<String>,
        #[serde(default = "default_exoware_port")]
        exoware_port: u16,
    },
    /// Local RocksDB-backed Exoware Store simulator (swappable with prod Exoware URL).
    ExowareSimulator {
        port: u16,
        #[serde(default = "default_max_open_files")]
        max_open_files: std::num::NonZeroU32,
    },
    /// Standalone Ethereum JSON-RPC 2.0 server backed by Exoware Store.
    Rpc {
        listen_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exoware_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exoware_api_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exoware_host: Option<String>,
        #[serde(default = "default_exoware_port")]
        exoware_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mempool_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mempool_host: Option<String>,
        #[serde(default = "default_remote_mempool_port")]
        mempool_port: u16,
    },
}

const fn default_exoware_port() -> u16 {
    DEFAULT_EXOWARE_PORT
}

const fn default_remote_mempool_port() -> u16 {
    DEFAULT_REMOTE_MEMPOOL_PORT
}

const fn default_max_open_files() -> std::num::NonZeroU32 {
    exoware_simulator::server::DEFAULT_MAX_OPEN_FILES
}

const fn default_leader_term_views() -> u32 {
    DEFAULT_TERM_LENGTH.get() as u32
}

const fn default_block_gas_limit() -> u64 {
    DEFAULT_BLOCK_GAS_LIMIT
}

/// Complete YAML configuration loaded by `commonware-evm --config <file>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Instance name matching `hosts.yaml` / `peers.yaml`.
    pub name: String,
    /// EVM chain ID.
    pub chain_id: u64,
    /// Blocks per consensus epoch.
    pub blocks_per_epoch: u64,
    /// Stable-leader term length in Simplex views.
    #[serde(default = "default_leader_term_views")]
    pub leader_term_views: u32,
    /// Block gas limit enforced during block building and verification.
    #[serde(default = "default_block_gas_limit")]
    pub block_gas_limit: u64,
    /// Genesis Validator Set precompile administrator address.
    pub admin_address: Address,
    /// Hex-encoded genesis `EpochInfo<MinSig, ed25519::PublicKey, Unit>`.
    pub epoch0_info_hex: String,
    /// Primary consensus validators (identical across every node).
    pub validators: Vec<PeerKey>,
    /// Non-voting secondary nodes (identical across every node).
    #[serde(default)]
    pub secondaries: Vec<PeerKey>,
    /// Directory for QMDB, Marshal archives, DKG secrets, or Exoware data.
    pub storage_dir: PathBuf,
    /// Port serving Prometheus `/metrics` (`9090` in `commonware-deployer` remote mode).
    pub metrics_port: u16,
    /// Tokio runtime worker thread count.
    pub worker_threads: usize,
    /// Rayon parallel execution thread count (injected once per node).
    pub rayon_threads: usize,
    /// Minimum log level (e.g. `info`, `debug`).
    pub log_level: String,
    /// Emit JSON-structured logs (enabled for Promtail/Loki in remote deployments).
    pub log_json: bool,
    /// Role-specific configuration.
    pub role: DeploymentRole,
}

impl NodeConfig {
    /// Reads and parses a YAML [`NodeConfig`] from disk.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    /// Writes this [`NodeConfig`] as YAML to `path`.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let yaml = serde_yaml::to_string(self)?;
        std::fs::write(path, yaml)?;
        Ok(())
    }

    /// Decodes the embedded genesis `EpochInfo`.
    pub fn decode_epoch0_info(
        &self,
    ) -> anyhow::Result<EpochInfo<MinSig, curve25519::VerifyingKey, Unit>> {
        let raw = commonware_formatting::from_hex(&self.epoch0_info_hex)
            .ok_or_else(|| anyhow::anyhow!("invalid epoch0_info_hex"))?;
        Ok(EpochInfo::decode_cfg(
            Copying(raw.as_slice()),
            &(
                crate::types::MAX_PARTICIPANTS,
                crate::types::MAX_SUPPORTED_MODE,
            ),
        )?)
    }

    /// Decodes all primary validator public keys.
    pub fn validator_pubkeys(&self) -> anyhow::Result<Vec<(String, curve25519::VerifyingKey)>> {
        decode_peer_keys(&self.validators)
    }

    /// Decodes all secondary peer public keys.
    pub fn secondary_pubkeys(&self) -> anyhow::Result<Vec<(String, curve25519::VerifyingKey)>> {
        decode_peer_keys(&self.secondaries)
    }
}

fn decode_peer_keys(peers: &[PeerKey]) -> anyhow::Result<Vec<(String, curve25519::VerifyingKey)>> {
    let mut out = Vec::with_capacity(peers.len());
    for p in peers {
        let raw = commonware_formatting::from_hex(&p.public_key_hex)
            .ok_or_else(|| anyhow::anyhow!("invalid hex pubkey for {}", p.name))?;
        let pk = curve25519::VerifyingKey::decode(Copying(raw.as_slice()))?;
        out.push((p.name.clone(), pk));
    }
    Ok(out)
}

/// Local peer address book (`peers.yaml`) written by `commonware-evm-deploy generate local`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeersFile {
    /// P2P socket addresses keyed by node name (`validator-0`, `secondary-0`, ...).
    pub p2p: BTreeMap<String, SocketAddr>,
    /// Optional host IPs keyed by instance name for resolving Exoware/mempool URLs locally.
    #[serde(default)]
    pub hosts: BTreeMap<String, IpAddr>,
}

impl PeersFile {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        std::fs::write(path, serde_yaml::to_string(self)?)?;
        Ok(())
    }
}

/// Returns the name of the validator elected for epoch 0, term 1 (`view = 1..=term_length`).
///
/// `RoundRobin` orders participants by public key (`OrderedSet`) and selects
/// `(epoch + term_index) % n = 1 % n` for view 1.
fn initial_term_leader_name(validator_keys: &[(String, curve25519::SigningKey, Share)]) -> String {
    let mut ordered: Vec<_> = validator_keys
        .iter()
        .map(|(name, sk, _)| (sk.public_key(), name.clone()))
        .collect();
    ordered.sort_by(|(a, _), (b, _)| a.cmp(b));
    let idx = if ordered.len() > 1 { 1 } else { 0 };
    ordered[idx].1.clone()
}

/// Resolves an instance's IP address from either `hosts.yaml` (remote) or `peers.yaml` (local).
pub fn resolve_host_ip(
    name: &str,
    hosts: Option<&Hosts>,
    peers: Option<&PeersFile>,
) -> Option<IpAddr> {
    if let Some(h) = hosts
        && let Some(found) = h.hosts.iter().find(|entry| entry.name == name)
    {
        return Some(found.ip);
    }
    if let Some(p) = peers {
        if let Some(ip) = p.hosts.get(name) {
            return Some(*ip);
        }
        if let Some(addr) = p.p2p.get(name) {
            return Some(addr.ip());
        }
    }
    None
}

/// Shared cluster generation parameters for both local and remote deployments.
#[derive(Clone, Debug)]
pub struct ClusterSpec {
    pub validators: usize,
    pub include_indexer: bool,
    pub include_rpc: bool,
    /// External Exoware URL; when `None`, deploys an `exoware-simulator` instance.
    pub external_exoware_url: Option<String>,
    /// Optional bearer API key for an authenticated production Exoware Store endpoint.
    pub exoware_api_key: Option<String>,
    pub seed: u64,
    pub chain_id: u64,
    pub blocks_per_epoch: u64,
    pub leader_term_views: u32,
    pub block_gas_limit: u64,
    pub worker_threads: usize,
    pub rayon_threads: usize,
    pub output_dir: PathBuf,
}

impl Default for ClusterSpec {
    fn default() -> Self {
        Self {
            validators: 4,
            include_indexer: true,
            include_rpc: true,
            external_exoware_url: None,
            exoware_api_key: None,
            seed: 42,
            chain_id: DEFAULT_CHAIN_ID,
            blocks_per_epoch: DEFAULT_BLOCKS_PER_EPOCH.get(),
            leader_term_views: DEFAULT_TERM_LENGTH.get() as u32,
            block_gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            worker_threads: 4,
            rayon_threads: 4,
            output_dir: PathBuf::from("./deploy"),
        }
    }
}

/// Local deployment options (`commonware-evm-deploy generate local`).
#[derive(Clone, Debug)]
pub struct LocalSpec {
    pub base_p2p_port: u16,
    pub base_http_port: u16,
    pub base_metrics_port: u16,
    pub exoware_port: u16,
    pub rpc_port: u16,
}

impl Default for LocalSpec {
    fn default() -> Self {
        Self {
            base_p2p_port: 3000,
            base_http_port: 8080,
            base_metrics_port: 9090,
            exoware_port: DEFAULT_EXOWARE_PORT,
            rpc_port: DEFAULT_RPC_PORT,
        }
    }
}

/// Remote AWS `commonware-deployer` options (`commonware-evm-deploy generate remote`).
#[derive(Clone, Debug)]
pub struct RemoteSpec {
    pub tag: String,
    pub regions: Vec<String>,
    pub instance_type: String,
    pub storage_size: i32,
    pub storage_class: String,
    pub monitoring_instance_type: String,
    pub monitoring_storage_size: i32,
    pub monitoring_storage_class: String,
    pub binary_path: String,
    pub http_cidr: String,
    pub rpc_cidr: String,
    pub profiling: bool,
    pub dashboard_source: Option<PathBuf>,
}

/// Summary returned after generating a local or remote bundle.
#[derive(Clone, Debug)]
pub struct GeneratedBundle {
    pub output_dir: PathBuf,
    pub admin_address: Address,
    pub admin_private_key_hex: String,
    pub threshold_public_key_hex: String,
    pub config_files: Vec<PathBuf>,
    pub mprocs_command: Option<String>,
    pub deployer_config_path: Option<PathBuf>,
}

struct GeneratedKeys {
    admin_address: Address,
    admin_private_key_hex: String,
    epoch0_info_hex: String,
    threshold_public_key_hex: String,
    validator_keys: Vec<(String, curve25519::SigningKey, Share)>,
    indexer_key: Option<(String, curve25519::SigningKey)>,
    validators_pub: Vec<PeerKey>,
    secondaries_pub: Vec<PeerKey>,
}

fn generate_cluster_keys(spec: &ClusterSpec) -> anyhow::Result<GeneratedKeys> {
    anyhow::ensure!(
        spec.validators >= 4,
        "at least 4 validators are required for BFT threshold DKG"
    );
    let mut signers = Vec::with_capacity(spec.validators);
    let mut pks = Vec::with_capacity(spec.validators);
    for i in 0..spec.validators {
        let sk = signing_key_from_seed(spec.seed.wrapping_add(i as u64 + 1));
        pks.push(sk.public_key());
        signers.push(sk);
    }
    let pk_set = Set::from_iter_dedup(pks);
    let mut rng = TestRng::new(spec.seed.wrapping_add(1000));
    let (output, shares) = deal::<MinSig, _, N3f1>(&mut rng, SHARING_MODE, pk_set.clone())
        .map_err(|e| anyhow::anyhow!("initial threshold deal failed: {e:?}"))?;

    let epoch0_info = EpochInfo {
        outcome: EpochOutcome::Success,
        epoch: commonware_consensus::types::Epoch::zero(),
        output: output.clone(),
        players: pk_set.clone(),
        next_players: pk_set,
        directory: Unit,
    };
    let epoch0_info_hex = commonware_formatting::hex(&epoch0_info.encode());
    let threshold_public_key_hex = commonware_formatting::hex(&output.public().public().encode());

    let admin_sk = signing_key_from_seed(spec.seed.wrapping_add(99_999));
    let admin_address = derive_address::<Sha256, _>(&admin_sk.public_key());
    let admin_private_key_hex = commonware_formatting::hex(&admin_sk.encode());

    let mut validator_keys = Vec::with_capacity(spec.validators);
    let mut validators_pub = Vec::with_capacity(spec.validators);
    for (i, sk) in signers.into_iter().enumerate() {
        let name = format!("validator-{i}");
        let pk = sk.public_key();
        let share = shares
            .get_value(&pk)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing threshold share for {name}"))?;
        validators_pub.push(PeerKey {
            name: name.clone(),
            public_key_hex: commonware_formatting::hex(&pk.encode()),
        });
        validator_keys.push((name, sk, share));
    }

    let mut secondaries_pub = Vec::new();
    let indexer_key = if spec.include_indexer {
        let idx_sk = signing_key_from_seed(spec.seed.wrapping_add(50_000));
        let name = "secondary-0".to_string();
        secondaries_pub.push(PeerKey {
            name: name.clone(),
            public_key_hex: commonware_formatting::hex(&idx_sk.public_key().encode()),
        });
        Some((name, idx_sk))
    } else {
        None
    };

    Ok(GeneratedKeys {
        admin_address,
        admin_private_key_hex,
        epoch0_info_hex,
        threshold_public_key_hex,
        validator_keys,
        indexer_key,
        validators_pub,
        secondaries_pub,
    })
}

/// Generates a complete local cluster bundle (`validator-*.yaml`, `secondary-0.yaml`,
/// `exoware.yaml`, `rpc.yaml`, `peers.yaml`, `threshold-public-key.hex`) and an
/// `mprocs` launch command.
pub fn generate_local_bundle(
    spec: &ClusterSpec,
    local: &LocalSpec,
) -> anyhow::Result<GeneratedBundle> {
    let keys = generate_cluster_keys(spec)?;
    let deploy_sim =
        (spec.include_indexer || spec.include_rpc) && spec.external_exoware_url.is_none();
    let mut used_ports = std::collections::BTreeSet::new();
    let mut claim_port = |label: &str, base: u16, offset: usize| -> anyhow::Result<u16> {
        let off = u16::try_from(offset)
            .map_err(|_| anyhow::anyhow!("port offset overflow for {label}"))?;
        let port = base
            .checked_add(off)
            .ok_or_else(|| anyhow::anyhow!("port overflow for {label}"))?;
        if !used_ports.insert(port) {
            anyhow::bail!("local port collision on port {port} ({label})");
        }
        Ok(port)
    };
    if deploy_sim {
        let _ = claim_port("exoware", local.exoware_port, 0)?;
        let _ = claim_port(
            "exoware-metrics",
            local.base_metrics_port,
            spec.validators + 10,
        )?;
    }
    for i in 0..spec.validators {
        let _ = claim_port("validator-p2p", local.base_p2p_port, i)?;
        let _ = claim_port("validator-http", local.base_http_port, i)?;
        let _ = claim_port("validator-metrics", local.base_metrics_port, i)?;
    }
    if spec.include_indexer {
        let _ = claim_port("indexer-p2p", local.base_p2p_port, spec.validators)?;
        let _ = claim_port("indexer-metrics", local.base_metrics_port, spec.validators)?;
    }
    if spec.include_rpc {
        let _ = claim_port("rpc", local.rpc_port, 0)?;
        let _ = claim_port("rpc-metrics", local.base_metrics_port, spec.validators + 11)?;
    }

    std::fs::create_dir_all(&spec.output_dir)?;
    let mut peers = PeersFile::default();
    let mut config_files = Vec::new();
    let mut mprocs_entries = Vec::new();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let effective_exoware_url = spec
        .external_exoware_url
        .clone()
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", local.exoware_port));

    if deploy_sim {
        let name = "exoware".to_string();
        peers.hosts.insert(name.clone(), loopback);
        let cfg = NodeConfig {
            name,
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: spec.output_dir.join("data-exoware"),
            metrics_port: local.base_metrics_port + spec.validators as u16 + 10,
            worker_threads: spec.worker_threads,
            rayon_threads: 1,
            log_level: "info".to_string(),
            log_json: false,
            role: DeploymentRole::ExowareSimulator {
                port: local.exoware_port,
                max_open_files: exoware_simulator::server::DEFAULT_MAX_OPEN_FILES,
            },
        };
        let path = spec.output_dir.join("exoware.yaml");
        cfg.save(&path)?;
        mprocs_entries.push(format!(
            "\"cargo run --release -p commonware-evm --bin commonware-evm -- --config {} --peers {}\"",
            path.display(),
            spec.output_dir.join("peers.yaml").display()
        ));
        config_files.push(path);
    }

    for (i, (name, sk, share)) in keys.validator_keys.iter().enumerate() {
        let p2p_port = local.base_p2p_port + i as u16;
        let http_port = local.base_http_port + i as u16;
        let metrics_port = local.base_metrics_port + i as u16;
        peers
            .p2p
            .insert(name.clone(), SocketAddr::new(loopback, p2p_port));
        peers.hosts.insert(name.clone(), loopback);

        let cfg = NodeConfig {
            name: name.clone(),
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: spec.output_dir.join(format!("data-{name}")),
            metrics_port,
            worker_threads: spec.worker_threads,
            rayon_threads: spec.rayon_threads,
            log_level: "info".to_string(),
            log_json: false,
            role: DeploymentRole::Validator {
                private_key_hex: commonware_formatting::hex(&sk.encode()),
                epoch0_share_hex: Some(commonware_formatting::hex(&share.encode())),
                p2p_port,
                mempool_http_port: Some(http_port),
            },
        };
        let path = spec.output_dir.join(format!("{name}.yaml"));
        cfg.save(&path)?;
        mprocs_entries.push(format!(
            "\"cargo run --release -p commonware-evm --bin commonware-evm -- --config {} --peers {}\"",
            path.display(),
            spec.output_dir.join("peers.yaml").display()
        ));
        config_files.push(path);
    }

    if let Some((name, sk)) = &keys.indexer_key {
        let p2p_port = local.base_p2p_port + spec.validators as u16;
        let metrics_port = local.base_metrics_port + spec.validators as u16;
        peers
            .p2p
            .insert(name.clone(), SocketAddr::new(loopback, p2p_port));
        peers.hosts.insert(name.clone(), loopback);

        let cfg = NodeConfig {
            name: name.clone(),
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: spec.output_dir.join(format!("data-{name}")),
            metrics_port,
            worker_threads: spec.worker_threads,
            rayon_threads: spec.rayon_threads,
            log_level: "info".to_string(),
            log_json: false,
            role: DeploymentRole::SecondaryIndexer {
                private_key_hex: commonware_formatting::hex(&sk.encode()),
                p2p_port,
                exoware_url: Some(effective_exoware_url.clone()),
                exoware_api_key: spec.exoware_api_key.clone(),
                exoware_host: None,
                exoware_port: local.exoware_port,
            },
        };
        let path = spec.output_dir.join(format!("{name}.yaml"));
        cfg.save(&path)?;
        mprocs_entries.push(format!(
            "\"cargo run --release -p commonware-evm --bin commonware-evm -- --config {} --peers {}\"",
            path.display(),
            spec.output_dir.join("peers.yaml").display()
        ));
        config_files.push(path);
    }

    if spec.include_rpc {
        let name = "rpc".to_string();
        peers.hosts.insert(name.clone(), loopback);
        let cfg = NodeConfig {
            name,
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: spec.output_dir.join("data-rpc"),
            metrics_port: local.base_metrics_port + spec.validators as u16 + 11,
            worker_threads: spec.worker_threads,
            rayon_threads: 1,
            log_level: "info".to_string(),
            log_json: false,
            role: DeploymentRole::Rpc {
                listen_port: local.rpc_port,
                exoware_url: Some(effective_exoware_url),
                exoware_api_key: spec.exoware_api_key.clone(),
                exoware_host: None,
                exoware_port: local.exoware_port,
                mempool_url: Some(format!("http://127.0.0.1:{}/tx", local.base_http_port)),
                mempool_host: None,
                mempool_port: local.base_http_port,
            },
        };
        let path = spec.output_dir.join("rpc.yaml");
        cfg.save(&path)?;
        mprocs_entries.push(format!(
            "\"cargo run --release -p commonware-evm --bin commonware-evm -- --config {} --peers {}\"",
            path.display(),
            spec.output_dir.join("peers.yaml").display()
        ));
        config_files.push(path);
    }

    let peers_path = spec.output_dir.join("peers.yaml");
    peers.save(&peers_path)?;
    std::fs::write(
        spec.output_dir.join("threshold-public-key.hex"),
        format!("{}\n", keys.threshold_public_key_hex),
    )?;
    let admin_key_path = spec.output_dir.join("admin-key.txt");
    std::fs::write(
        &admin_key_path,
        format!(
            "admin_address={}\nadmin_private_key_hex={}\n",
            keys.admin_address, keys.admin_private_key_hex
        ),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&admin_key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(GeneratedBundle {
        output_dir: spec.output_dir.clone(),
        admin_address: keys.admin_address,
        admin_private_key_hex: keys.admin_private_key_hex,
        threshold_public_key_hex: keys.threshold_public_key_hex,
        config_files,
        mprocs_command: Some(format!("mprocs {}", mprocs_entries.join(" "))),
        deployer_config_path: None,
    })
}

/// Generates a remote AWS `commonware-deployer` bundle (`config.yaml`, per-instance
/// configs, `dashboard.json`, and `threshold-public-key.hex`).
pub fn generate_remote_bundle(
    spec: &ClusterSpec,
    remote: &RemoteSpec,
) -> anyhow::Result<GeneratedBundle> {
    anyhow::ensure!(
        !remote.regions.is_empty(),
        "at least one AWS region must be specified"
    );
    std::fs::create_dir_all(&spec.output_dir)?;
    let keys = generate_cluster_keys(spec)?;

    let mut config_files = Vec::new();
    let mut instances = Vec::new();
    let data_root = PathBuf::from("/home/ubuntu/data");

    let deploy_sim =
        (spec.include_indexer || spec.include_rpc) && spec.external_exoware_url.is_none();
    let exoware_host_name = deploy_sim.then(|| "exoware".to_string());

    let make_instance = |name: String, region: String, cfg_filename: String| InstanceConfig {
        name,
        region,
        availability_zone_group: None,
        instance_type: remote.instance_type.clone(),
        storage_size: remote.storage_size,
        storage_class: remote.storage_class.clone(),
        storage_iops: None,
        storage_throughput: None,
        bandwidth_weighting: BandwidthWeighting::Default,
        binary: remote.binary_path.clone(),
        config: format!("./{cfg_filename}"),
        profiling: remote.profiling,
    };

    for (i, (name, sk, share)) in keys.validator_keys.iter().enumerate() {
        let region = remote.regions[i % remote.regions.len()].clone();
        let cfg_filename = format!("{name}.yaml");
        let cfg = NodeConfig {
            name: name.clone(),
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: data_root.join(name),
            metrics_port: METRICS_PORT,
            worker_threads: spec.worker_threads,
            rayon_threads: spec.rayon_threads,
            log_level: "info".to_string(),
            log_json: true,
            role: DeploymentRole::Validator {
                private_key_hex: commonware_formatting::hex(&sk.encode()),
                epoch0_share_hex: Some(commonware_formatting::hex(&share.encode())),
                p2p_port: DEFAULT_REMOTE_P2P_PORT,
                mempool_http_port: Some(DEFAULT_REMOTE_MEMPOOL_PORT),
            },
        };
        let path = spec.output_dir.join(&cfg_filename);
        cfg.save(&path)?;
        config_files.push(path);
        instances.push(make_instance(name.clone(), region, cfg_filename));
    }

    if let Some((name, sk)) = &keys.indexer_key {
        let region = remote.regions[0].clone();
        let cfg_filename = format!("{name}.yaml");
        let cfg = NodeConfig {
            name: name.clone(),
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: data_root.join(name),
            metrics_port: METRICS_PORT,
            worker_threads: spec.worker_threads,
            rayon_threads: spec.rayon_threads,
            log_level: "info".to_string(),
            log_json: true,
            role: DeploymentRole::SecondaryIndexer {
                private_key_hex: commonware_formatting::hex(&sk.encode()),
                p2p_port: DEFAULT_REMOTE_P2P_PORT,
                exoware_url: spec.external_exoware_url.clone(),
                exoware_api_key: spec.exoware_api_key.clone(),
                exoware_host: exoware_host_name.clone(),
                exoware_port: DEFAULT_EXOWARE_PORT,
            },
        };
        let path = spec.output_dir.join(&cfg_filename);
        cfg.save(&path)?;
        config_files.push(path);
        instances.push(make_instance(name.clone(), region, cfg_filename));
    }

    if deploy_sim {
        let name = "exoware".to_string();
        let region = remote.regions[0].clone();
        let cfg_filename = "exoware.yaml".to_string();
        let cfg = NodeConfig {
            name: name.clone(),
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: data_root.join("exoware"),
            metrics_port: METRICS_PORT,
            worker_threads: spec.worker_threads,
            rayon_threads: 1,
            log_level: "info".to_string(),
            log_json: true,
            role: DeploymentRole::ExowareSimulator {
                port: DEFAULT_EXOWARE_PORT,
                max_open_files: exoware_simulator::server::DEFAULT_MAX_OPEN_FILES,
            },
        };
        let path = spec.output_dir.join(&cfg_filename);
        cfg.save(&path)?;
        config_files.push(path);
        instances.push(make_instance(name, region, cfg_filename));
    }

    if spec.include_rpc {
        let name = "rpc".to_string();
        let region = remote.regions[0].clone();
        let cfg_filename = "rpc.yaml".to_string();
        let cfg = NodeConfig {
            name: name.clone(),
            chain_id: spec.chain_id,
            blocks_per_epoch: spec.blocks_per_epoch,
            leader_term_views: spec.leader_term_views,
            block_gas_limit: spec.block_gas_limit,
            admin_address: keys.admin_address,
            epoch0_info_hex: keys.epoch0_info_hex.clone(),
            validators: keys.validators_pub.clone(),
            secondaries: keys.secondaries_pub.clone(),
            storage_dir: data_root.join("rpc"),
            metrics_port: METRICS_PORT,
            worker_threads: spec.worker_threads,
            rayon_threads: 1,
            log_level: "info".to_string(),
            log_json: true,
            role: DeploymentRole::Rpc {
                listen_port: DEFAULT_RPC_PORT,
                exoware_url: spec.external_exoware_url.clone(),
                exoware_api_key: spec.exoware_api_key.clone(),
                exoware_host: exoware_host_name,
                exoware_port: DEFAULT_EXOWARE_PORT,
                mempool_url: None,
                mempool_host: Some(initial_term_leader_name(&keys.validator_keys)),
                mempool_port: DEFAULT_REMOTE_MEMPOOL_PORT,
            },
        };
        let path = spec.output_dir.join(&cfg_filename);
        cfg.save(&path)?;
        config_files.push(path);
        instances.push(make_instance(name, region, cfg_filename));
    }

    let dashboard_dest = spec.output_dir.join("dashboard.json");
    match &remote.dashboard_source {
        Some(src) => {
            std::fs::copy(src, &dashboard_dest)?;
        }
        None => {
            std::fs::write(&dashboard_dest, DEFAULT_DASHBOARD_JSON)?;
        }
    }

    let mut ports = vec![
        PortConfig {
            protocol: "tcp".to_string(),
            port: DEFAULT_REMOTE_P2P_PORT,
            cidr: "0.0.0.0/0".to_string(),
        },
        PortConfig {
            protocol: "tcp".to_string(),
            port: DEFAULT_REMOTE_MEMPOOL_PORT,
            cidr: remote.http_cidr.clone(),
        },
    ];
    if deploy_sim {
        ports.push(PortConfig {
            protocol: "tcp".to_string(),
            port: DEFAULT_EXOWARE_PORT,
            cidr: remote.http_cidr.clone(),
        });
    }
    if spec.include_rpc {
        ports.push(PortConfig {
            protocol: "tcp".to_string(),
            port: DEFAULT_RPC_PORT,
            cidr: remote.rpc_cidr.clone(),
        });
    }

    let deployer_cfg = DeployerConfig {
        tag: remote.tag.clone(),
        monitoring: MonitoringConfig {
            instance_type: remote.monitoring_instance_type.clone(),
            storage_size: remote.monitoring_storage_size,
            storage_class: remote.monitoring_storage_class.clone(),
            storage_iops: None,
            storage_throughput: None,
            bandwidth_weighting: BandwidthWeighting::Default,
            dashboard: "./dashboard.json".to_string(),
        },
        instances,
        ports,
    };

    let deployer_config_path = spec.output_dir.join("config.yaml");
    std::fs::write(&deployer_config_path, serde_yaml::to_string(&deployer_cfg)?)?;
    std::fs::write(
        spec.output_dir.join("threshold-public-key.hex"),
        format!("{}\n", keys.threshold_public_key_hex),
    )?;
    let admin_key_path = spec.output_dir.join("admin-key.txt");
    std::fs::write(
        &admin_key_path,
        format!(
            "admin_address={}\nadmin_private_key_hex={}\n",
            keys.admin_address, keys.admin_private_key_hex
        ),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&admin_key_path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(GeneratedBundle {
        output_dir: spec.output_dir.clone(),
        admin_address: keys.admin_address,
        admin_private_key_hex: keys.admin_private_key_hex,
        threshold_public_key_hex: keys.threshold_public_key_hex,
        config_files,
        mprocs_command: None,
        deployer_config_path: Some(deployer_config_path),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_local_and_remote_deployer_bundles() {
        let tmp_local = tempfile::tempdir().expect("local tempdir");
        let local_spec = ClusterSpec {
            output_dir: tmp_local.path().to_path_buf(),
            ..ClusterSpec::default()
        };
        let local_bundle =
            generate_local_bundle(&local_spec, &LocalSpec::default()).expect("local bundle");
        assert!(local_bundle.mprocs_command.is_some());
        assert_eq!(local_bundle.config_files.len(), 7);
        let v0 = NodeConfig::load(&tmp_local.path().join("validator-0.yaml")).expect("load v0");
        assert_eq!(v0.validators.len(), 4);
        assert_eq!(v0.secondaries.len(), 1);
        assert!(v0.decode_epoch0_info().is_ok());
        let peers = PeersFile::load(&tmp_local.path().join("peers.yaml")).expect("load peers");
        assert_eq!(peers.p2p.len(), 5);

        let tmp_remote = tempfile::tempdir().expect("remote tempdir");
        let remote_cluster = ClusterSpec {
            output_dir: tmp_remote.path().to_path_buf(),
            ..ClusterSpec::default()
        };
        let remote_spec = RemoteSpec {
            tag: "evm-test-cluster".to_string(),
            regions: vec!["us-east-1".to_string(), "us-west-2".to_string()],
            instance_type: "c8g.2xlarge".to_string(),
            storage_size: 75,
            storage_class: "gp3".to_string(),
            monitoring_instance_type: "c8g.xlarge".to_string(),
            monitoring_storage_size: 100,
            monitoring_storage_class: "gp3".to_string(),
            binary_path: "./commonware-evm".to_string(),
            http_cidr: "10.0.0.0/8".to_string(),
            rpc_cidr: "0.0.0.0/0".to_string(),
            profiling: true,
            dashboard_source: None,
        };
        let remote_bundle =
            generate_remote_bundle(&remote_cluster, &remote_spec).expect("remote bundle");
        let cfg_yaml =
            std::fs::read_to_string(remote_bundle.deployer_config_path.expect("config.yaml"))
                .expect("read config.yaml");
        let parsed: DeployerConfig =
            serde_yaml::from_str(&cfg_yaml).expect("parse deployer config");
        assert_eq!(parsed.tag, "evm-test-cluster");
        assert_eq!(parsed.instances.len(), 7);
        assert_eq!(parsed.monitoring.dashboard, "./dashboard.json");

        let dash: serde_json::Value =
            serde_json::from_str(DEFAULT_DASHBOARD_JSON).expect("valid dashboard.json");
        assert_eq!(dash["title"], "Commonware Parallel EVM");
        assert!(dash["panels"].as_array().expect("panels").len() >= 20);
    }
}

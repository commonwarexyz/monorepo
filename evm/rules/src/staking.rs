//! Validator names, epoch keys and live peer addresses at `0x0200`.

use crate::{CwEvmTypes, VALIDATOR_PRECOMPILE_ADDRESS};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::sol;
use commonware_codec::{Copying, DecodeExt as _, FixedSize};
use commonware_cryptography_wots_c::{
    WotsCKeccakW512,
    consensus::{EpochConfig, EpochRoots},
};
use commonware_utils::{
    Array,
    ordered::{Map, Set},
};
use evm2::precompiles::{Precompile, PrecompileFn, PrecompileId};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

mod manager;
pub mod signals;
mod submission;
pub mod voting;

pub use submission::Submission;

/// Maximum number of registered validators per epoch.
pub const MAX_VALIDATORS: usize = 256;

/// Number of consecutive peer sets retained by the validator network.
pub const PEER_HISTORY: usize = 4;

/// Committees of at least this size at genesis use erasure coding.
pub const MIN_CODED_VALIDATORS: usize = 4;

/// Registry words per key, including its length.
pub const VALIDATOR_KEY_WORDS: u64 = 64;
const MAX_KEY_BYTES: usize = ((VALIDATOR_KEY_WORDS - 1) * 32) as usize;

const SLOT_ADMIN: U256 = U256::from_limbs([0, 0, 0, 0]);
const SLOT_COUNT: U256 = U256::from_limbs([1, 0, 0, 0]);
const SLOT_REGISTRY_COUNT: U256 = U256::from_limbs([4, 0, 0, 0]);
const SLOT_VOTING_LAYOUT: U256 = U256::from_limbs([6, 0, 0, 0]);
const SLOT_MIN_COUNT: U256 = U256::from_limbs([5, 0, 0, 0]);
const SLOT_UPGRADE_COUNT: U256 = U256::from_limbs([7, 0, 0, 0]);
const SLOT_UPGRADE_SIGNALS: U256 = U256::from_limbs([8, 0, 0, 0]);

// An upgrade can be pending while all retained epochs use distinct rules.
// Store one entry per decision so long gaps never erase an active revision.
//
//   slot 7    8        9..10       11..12     ...   17..18
//        count signals (epoch, ID) (epoch, ID) ...   (epoch, ID)
const UPGRADE_HISTORY: u64 = PEER_HISTORY as u64 + 1;

fn upgrade_slot(index: u64) -> U256 {
    U256::from(9 + 2 * (index % UPGRADE_HISTORY))
}

const CURRENT_IDS_BASE: u64 = 0x1000;

// The first edit in epoch e saves the IDs active in e. The next edit
// in that bucket is at least PEER_HISTORY epochs later.
//
//   bucket e % PEER_HISTORY     [e + 1 | count | (name ID, key ID) ...]
//   current                     [(name ID, key ID) ...]
//                                      |       |
//                               live address   immutable key
struct History {
    tag: U256,
    count: U256,
    ids: u64,
}

impl History {
    const BASE: u64 = 0x2000;
    const WIDTH: u64 = MAX_VALIDATORS as u64 + 2;

    fn contains(slot: U256) -> bool {
        let end = Self::BASE + PEER_HISTORY as u64 * Self::WIDTH;
        (U256::from(Self::BASE)..U256::from(end)).contains(&slot)
    }

    const fn for_epoch(epoch: u64) -> Self {
        let index = epoch % PEER_HISTORY as u64;
        let base = Self::BASE + index * Self::WIDTH;
        Self {
            tag: member_id_slot(base, 0),
            count: member_id_slot(base, 1),
            ids: base + 2,
        }
    }
}

sol! {
    /// Administer the upcoming committee and the live addresses of its peers.
    interface IValidatorManager {
        /// IPv4 addresses use IPv4-mapped IPv6 bytes in network order.
        struct Endpoint {
            bytes16 ingress;
            uint16 port;
            bytes16 egress;
        }

        /// A relayer can submit a record signed by the validator for the next epoch.
        function registerVoteKeys(uint16 index, bytes name, bytes registration) external;
        function getVoteKeys(bytes name, uint64 epoch) external view returns (bytes);
        /// Submit one authenticated endorsement per active validator per epoch.
        function signalUpgrade(uint16 index, bytes name, uint64 epoch, bytes32 rules, bytes signature) external;
        /// Rules endorsed at this index in the active roster, or zero if absent.
        function getUpgradeSignal(uint16 index) external view returns (bytes32 rules);
        function getActiveValidatorCount() external view returns (uint256);
        function getActiveValidator(uint16 index) external view returns (bytes);
        /// Select installed rules at a future epoch. Only the admin may schedule.
        function scheduleUpgrade(uint64 epoch, bytes32 rules) external;
        /// Most recently scheduled activation, or two zeros before the first.
        function getUpgrade() external view returns (uint64 epoch, bytes32 rules);
        function getAdmin() external view returns (address);
        function getValidatorCount() external view returns (uint256);
        function getValidator(uint256 index) external view returns (bytes);
        function getValidators() external view returns (bytes[]);
        function isValidator(bytes name) external view returns (bool);
        function getPeer(bytes name) external view returns (bytes networkKey, Endpoint endpoint);
        /// An empty host and port zero mean there is no public relay.
        function getSubmission(bytes name) external view returns (string host, uint16 port);
        function setSubmission(bytes name, string host, uint16 port) external;
        function setAdmin(address newAdmin) external;
        function addValidator(bytes name, bytes networkKey, Endpoint endpoint, string host, uint16 port) external;
        function removeValidator(bytes name) external;
        function setNetworkKey(bytes name, bytes networkKey) external;
        function setAddress(bytes name, Endpoint endpoint) external;
        /// Each byte string concatenates one fixed-width encoding per endpoint.
        function setValidators(bytes names, bytes networkKeys, Endpoint[] endpoints) external;
    }
}

/// Handshake credential and dial and filter addresses for one stable validator name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorPeer<K> {
    /// Key used by the epoch's named handshake suite.
    pub network_key: K,
    /// Socket other validators dial.
    pub ingress: SocketAddr,
    /// Source IP other validators accept.
    pub egress: IpAddr,
    /// Optional public relay. Its address never authorizes a P2P connection.
    pub submission: Option<Submission>,
    /// Encoded voting roots for this exact epoch. A missing set leaves the
    /// stable identity eligible to vote with its stateless key.
    pub voting_roots: Option<Bytes>,
}

impl<K: Array> ValidatorPeer<K> {
    /// Use the same IP in both directions.
    pub const fn symmetric(network_key: K, ingress: SocketAddr) -> Self {
        Self {
            network_key,
            ingress,
            egress: ingress.ip(),
            submission: None,
            voting_roots: None,
        }
    }

    /// Encode the endpoint for a registry call.
    pub fn endpoint(&self) -> IValidatorManager::Endpoint {
        const fn ip(value: IpAddr) -> [u8; 16] {
            match value {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            }
            .octets()
        }
        IValidatorManager::Endpoint {
            ingress: ip(self.ingress.ip()).into(),
            port: self.ingress.port(),
            egress: ip(self.egress).into(),
        }
    }

    /// Encode this name and peer in an admin transaction.
    pub fn registration(&self, name: &impl Array) -> IValidatorManager::addValidatorCall {
        IValidatorManager::addValidatorCall {
            name: Bytes::copy_from_slice(&name.encode()),
            networkKey: Bytes::copy_from_slice(&self.network_key.encode()),
            endpoint: self.endpoint(),
            host: self
                .submission
                .as_ref()
                .map_or_else(String::new, |s| s.host().to_owned()),
            port: self.submission.as_ref().map_or(0, Submission::port),
        }
    }

    fn from_endpoint(
        network_key: K,
        endpoint: &IValidatorManager::Endpoint,
        submission: Option<Submission>,
    ) -> Result<Self, PolicyError> {
        let (ingress, egress) = endpoint.addresses()?;
        Ok(Self {
            network_key,
            ingress,
            egress,
            submission,
            voting_roots: None,
        })
    }
}

impl IValidatorManager::Endpoint {
    fn addresses(&self) -> Result<(SocketAddr, IpAddr), PolicyError> {
        let ingress = IpAddr::V6(Ipv6Addr::from(self.ingress.0)).to_canonical();
        let egress = IpAddr::V6(Ipv6Addr::from(self.egress.0)).to_canonical();
        if self.port == 0
            || [ingress, egress].iter().any(|ip| {
                ip.is_unspecified()
                    || ip.is_multicast()
                    || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            })
        {
            return Err(PolicyError::InvalidCommittee(
                "invalid peer endpoint".into(),
            ));
        }
        Ok((SocketAddr::new(ingress, self.port), egress))
    }

    fn words(&self) -> [U256; 2] {
        let ip = U256::from(u128::from_be_bytes(self.ingress.0));
        [
            ip | (U256::from(self.port) << 128),
            U256::from(u128::from_be_bytes(self.egress.0)),
        ]
    }

    fn from_words([ingress, egress]: [U256; 2]) -> Self {
        Self {
            ingress: ingress.wrapping_to::<u128>().to_be_bytes().into(),
            port: ingress.as_limbs()[2] as u16,
            egress: egress.wrapping_to::<u128>().to_be_bytes().into(),
        }
    }
}

#[derive(Clone, Copy)]
struct Member {
    name: u64,
    key: u64,
}

impl Member {
    const fn pack(self) -> U256 {
        U256::from_limbs([self.name, self.key, 0, 0])
    }

    const fn unpack(word: U256) -> Self {
        Self {
            name: word.as_limbs()[0],
            key: word.as_limbs()[1],
        }
    }
}

const fn member_id_slot(base: u64, index: usize) -> U256 {
    U256::from_limbs([base + index as u64, 0, 0, 0])
}

const fn registry_key_word_slot(key_id: u64, word: usize) -> U256 {
    U256::from_limbs([word as u64, key_id, 1, 0])
}

const fn endpoint_slots(name: u64) -> [U256; 2] {
    [
        U256::from_limbs([0, name, 2, 0]),
        U256::from_limbs([1, name, 2, 0]),
    ]
}

fn key_id_lookup_slot(canonical_key: &[u8]) -> U256 {
    let mut buf = Vec::with_capacity(16 + canonical_key.len());
    buf.extend_from_slice(b"CW_VAL_KEY_ID_V1");
    buf.extend_from_slice(canonical_key);
    U256::from_be_bytes(keccak256(&buf).0)
}

fn encode_key_words(key_bytes: &[u8]) -> Result<Vec<U256>, PolicyError> {
    if key_bytes.is_empty() || key_bytes.len() > MAX_KEY_BYTES {
        return Err(PolicyError::InvalidCommittee(format!(
            "validator key length {} out of bounds (1..={MAX_KEY_BYTES})",
            key_bytes.len()
        )));
    }
    let mut words = Vec::with_capacity(1 + key_bytes.len().div_ceil(32));
    words.push(U256::from(key_bytes.len()));
    for chunk in key_bytes.chunks(32) {
        let mut buf = [0u8; 32];
        buf[..chunk.len()].copy_from_slice(chunk);
        words.push(U256::from_be_bytes(buf));
    }
    Ok(words)
}

fn decode_key_words(len: usize, words: &[U256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for word in words {
        let remaining = len.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let bytes = word.to_be_bytes::<32>();
        let take = remaining.min(32);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

/// Errors produced by [`StakingPolicy`] committee resolution or hooks.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// Storage read failed.
    #[error("state read failed: {0}")]
    State(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// A speculative parent was displaced while reading the committee.
    #[error("stale committee snapshot")]
    Stale,
    /// The state owner shut down while resolving the committee.
    #[error("state reader closed")]
    Closed,
    /// Stored validator set is empty or invalid.
    #[error("invalid validator committee: {0}")]
    InvalidCommittee(String),
    /// Custom policy execution failure.
    #[error("policy error: {0}")]
    Custom(String),
}

/// Read-only storage snapshot used by [`StakingPolicy::validators`].
pub trait StateSnapshot: Send + Sync {
    /// Reads a storage slot at `address` from current state.
    fn storage(
        &self,
        address: Address,
        slot: U256,
    ) -> impl Future<Output = Result<U256, PolicyError>> + Send;
}

/// Resolves validator names and peer credentials from finalized state.
pub trait StakingPolicy<P: Array>: Clone + Send + Sync + 'static {
    /// Per-name material handed to the host's peer manager.
    type Peer: Clone + Send + Sync + 'static;

    /// Precompiles installed alongside the base EVM and account manager.
    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>>;

    /// Policy-owned system accounts kept alive by a nonzero genesis nonce.
    fn system_accounts(&self) -> Vec<Address>;

    /// Initial storage for policy-owned system accounts.
    fn genesis_storage(&self) -> Result<Vec<(Address, U256, U256)>, PolicyError> {
        Ok(Vec::new())
    }

    /// Resolve the names and credentials that may participate in `epoch`.
    /// Startup reads the latest [`PEER_HISTORY`] epochs from the same snapshot.
    /// A new chain resolves epoch zero from the genesis allocation.
    fn validators<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> impl Future<Output = Result<Map<P, Self::Peer>, PolicyError>> + Send;

    /// Check trusted input before connecting, and again against the synced roster.
    /// Policies with separate handshake keys must also compare those keys.
    fn validate_bootstrap(
        &self,
        trusted: &Map<P, Self::Peer>,
        active: Option<&Map<P, Self::Peer>>,
    ) -> Result<(), PolicyError> {
        if let Some(peers) = active
            && (peers.keys() != trusted.keys()
                || peers
                    .values()
                    .iter()
                    .zip(trusted.values())
                    .any(|(a, b)| Self::voting_key(a) != Self::voting_key(b)))
        {
            return Err(PolicyError::InvalidCommittee(
                "bootstrap roster mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Latest on-chain decision effective for this epoch. A policy using
    /// it to select voting keys must cover all retained rosters at startup.
    /// Policies without governance use the host schedule.
    fn activation(
        &self,
        _epoch: u64,
        _state: &impl StateSnapshot,
    ) -> impl Future<Output = Result<Option<(u64, B256)>, PolicyError>> + Send {
        async { Ok(None) }
    }

    /// Identifier for any registration rules the voting scheme must share.
    /// A policy that uses permanent identities needs no additional configuration.
    fn voting_profile(&self) -> Option<B256> {
        None
    }

    /// Public voting material for this epoch, in the host's chosen encoding.
    /// The voting scheme decides how to authenticate a peer without a record.
    fn voting_key(_peer: &Self::Peer) -> Option<Bytes> {
        None
    }

    /// Public transaction relay for this peer, if the chain supports submission.
    fn submission(_peer: &Self::Peer) -> Option<&Submission> {
        None
    }

    /// Whether this finalized write can change an active peer's address.
    fn changes_address(&self, _address: Address, _slot: U256) -> bool {
        false
    }

    /// Optional system call after the last user transaction.
    fn on_block_end_system_tx(&self, _epoch: u64, _height: u64) -> Option<evm2::evm::SystemTx> {
        None
    }
}

/// Fixed committee for hosts that manage their own peer credentials.
#[derive(Clone, Debug)]
pub struct StaticCommitteePolicy<P: Array> {
    participants: Arc<Map<P, ()>>,
}

impl<P: Array> StaticCommitteePolicy<P> {
    /// Use the supplied names in every epoch.
    pub fn new(participants: Set<P>) -> Self {
        let peers = vec![(); participants.len()];
        Self {
            participants: Arc::new(
                Map::from_parts(participants, peers).expect("one entry per name"),
            ),
        }
    }
}

impl<P: Array> StakingPolicy<P> for StaticCommitteePolicy<P> {
    type Peer = ();

    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        Vec::new()
    }

    fn system_accounts(&self) -> Vec<Address> {
        Vec::new()
    }

    async fn validators<R: StateSnapshot>(
        &self,
        _epoch: u64,
        _state: &R,
    ) -> Result<Map<P, ()>, PolicyError> {
        Ok((*self.participants).clone())
    }
}

#[derive(Clone, Copy, Debug)]
struct Registration {
    profile: B256,
    width: usize,
    handler: PrecompileFn<CwEvmTypes>,
}

/// On-chain registry with an independent name type `P` and handshake key type `K`.
#[derive(Clone, Debug)]
pub struct AdminValidatorPolicy<P: Array, K: Array = P> {
    admin: Address,
    genesis: Arc<Map<P, ValidatorPeer<K>>>,
    voting: Option<Registration>,
    signals: Option<PrecompileFn<CwEvmTypes>>,
}

impl<P: Array, K: Array> AdminValidatorPolicy<P, K> {
    /// The admin may be a wallet or a contract. The zero address disables edits.
    pub fn new(admin: Address, validators: Map<P, ValidatorPeer<K>>) -> Self {
        Self {
            admin,
            genesis: Arc::new(validators),
            voting: None,
            signals: None,
        }
    }

    /// A PQ admin can activate its wallet and update the registry in the same transaction.
    pub fn from_bootstrap_spec(
        spec: &crate::BootstrapSpec,
        validators: Map<P, ValidatorPeer<K>>,
    ) -> Self {
        Self::new(spec.compute_address(), validators)
    }

    fn validate_voting_keys(&self, peers: &Map<P, ValidatorPeer<K>>) -> Result<(), PolicyError> {
        let width = self.voting.map(|registration| registration.width);
        if width.is_some_and(|len| len > MAX_KEY_BYTES)
            || peers
                .values()
                .iter()
                .filter_map(|p| p.voting_roots.as_ref())
                .any(|r| Some(r.len()) != width)
        {
            return Err(PolicyError::InvalidCommittee(
                "unexpected voting root width".into(),
            ));
        }
        Ok(())
    }

    /// Address authorized to edit the registry at genesis.
    pub const fn admin(&self) -> Address {
        self.admin
    }
}

impl<P: commonware_cryptography::PublicKey, K: Array> AdminValidatorPolicy<P, K> {
    /// Allow validators to endorse rules using their registered identity keys.
    /// Use the same verifier on every node executing this policy.
    pub fn with_upgrade_signals(mut self) -> Self {
        self.signals = Some(manager::with_signals::<P, K>);
        self
    }
}

impl<K: Array> AdminValidatorPolicy<voting::Identity, K> {
    /// Enable WOTS+C renewals signed by the validator's SLH-DSA key.
    /// The identity key can also endorse upgrades.
    pub fn with_wots<E: EpochConfig>(mut self) -> Self {
        self.voting = Some(Registration {
            profile: voting::profile::<E>(),
            width: EpochRoots::<WotsCKeccakW512, E>::SIZE,
            handler: manager::with_voting::<K, E>,
        });
        self
    }
}

fn validate_keys<P: Array, K: Array>(
    validators: &Map<P, ValidatorPeer<K>>,
) -> Result<(), PolicyError> {
    if validators.is_empty() || validators.len() > MAX_VALIDATORS {
        return Err(PolicyError::InvalidCommittee(
            "invalid validator count".into(),
        ));
    }
    let mut keys = BTreeSet::new();
    for peer in validators.values() {
        if !keys.insert(&peer.network_key) {
            return Err(PolicyError::InvalidCommittee(
                "duplicate network key".into(),
            ));
        }
        if peer.endpoint().addresses()? != (peer.ingress, peer.egress) {
            return Err(PolicyError::InvalidCommittee(
                "noncanonical peer endpoint".into(),
            ));
        }
    }
    Ok(())
}

async fn stored_key<R: StateSnapshot>(state: &R, id: u64) -> Result<Vec<u8>, PolicyError> {
    let len = state
        .storage(VALIDATOR_PRECOMPILE_ADDRESS, registry_key_word_slot(id, 0))
        .await?;
    if len.is_zero() || len > U256::from(MAX_KEY_BYTES) {
        return Err(PolicyError::InvalidCommittee(
            "invalid stored key length".into(),
        ));
    }
    let len = len.to::<usize>();
    let mut words = Vec::with_capacity(len.div_ceil(32));
    for i in 1..=len.div_ceil(32) {
        words.push(
            state
                .storage(VALIDATOR_PRECOMPILE_ADDRESS, registry_key_word_slot(id, i))
                .await?,
        );
    }
    Ok(decode_key_words(len, &words))
}

impl<P: Array, K: Array> StakingPolicy<P> for AdminValidatorPolicy<P, K> {
    type Peer = ValidatorPeer<K>;

    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        let (id, handler): (PrecompileId, PrecompileFn<CwEvmTypes>) =
            if let Some(registration) = self.voting {
                (voting::REGISTRY, registration.handler)
            } else if let Some(handler) = self.signals {
                (signals::REGISTRY, handler)
            } else {
                (
                    PrecompileId::custom("VALIDATOR_MANAGER"),
                    manager::validator_manager_precompile::<P, K>,
                )
            };
        vec![Precompile::new(VALIDATOR_PRECOMPILE_ADDRESS, id, handler)]
    }

    fn system_accounts(&self) -> Vec<Address> {
        vec![VALIDATOR_PRECOMPILE_ADDRESS]
    }

    fn genesis_storage(&self) -> Result<Vec<(Address, U256, U256)>, PolicyError> {
        // The transport format is fixed at genesis. A coded chain must retain
        // enough members to reconstruct a block after any committee change.
        validate_keys(&self.genesis)?;
        self.validate_voting_keys(&self.genesis)?;
        let count = self.genesis.len();
        let minimum = if count >= MIN_CODED_VALIDATORS {
            MIN_CODED_VALIDATORS
        } else {
            1
        };
        let mut slots = vec![
            (SLOT_MIN_COUNT, U256::from(minimum)),
            (SLOT_ADMIN, U256::from_be_bytes(self.admin.into_word().0)),
            (SLOT_COUNT, U256::from(count)),
        ];

        if let Some(profile) = self.voting_profile() {
            slots.push((SLOT_VOTING_LAYOUT, U256::from_be_bytes(profile.0)));
        } else if self.signals.is_some() {
            // The WOTS+C profile already enables endorsements. Stateless
            // committees commit their choice separately in genesis.
            slots.push((SLOT_UPGRADE_SIGNALS, U256::ONE));
        }

        // Names and handshake keys share the immutable key dictionary.
        let mut keys = BTreeMap::new();
        for (index, (name, peer)) in self.genesis.iter_pairs().enumerate() {
            let mut intern = |key: &[u8]| -> Result<u64, PolicyError> {
                if let Some(id) = keys.get(key) {
                    return Ok(*id);
                }
                let id = keys.len() as u64;
                for (w, word) in encode_key_words(key)?.into_iter().enumerate() {
                    slots.push((registry_key_word_slot(id, w), word));
                }
                slots.push((key_id_lookup_slot(key), U256::from(id + 1)));
                keys.insert(key.to_vec(), id);
                Ok(id)
            };
            let member = Member {
                name: intern(&name.encode())?,
                key: intern(&peer.network_key.encode())?,
            };
            slots.push((member_id_slot(CURRENT_IDS_BASE, index), member.pack()));
            if let Some(roots) = &peer.voting_roots {
                slots.extend(voting::words(&name.encode(), 0, roots)?);
            }
            slots.extend(
                endpoint_slots(member.name)
                    .into_iter()
                    .zip(peer.endpoint().words()),
            );
            for (index, word) in submission::encode(peer.submission.as_ref())
                .into_iter()
                .enumerate()
            {
                slots.push((submission::slot(member.name, index), word));
            }
        }
        slots.push((SLOT_REGISTRY_COUNT, U256::from(keys.len())));
        Ok(slots
            .into_iter()
            .map(|(slot, value)| (VALIDATOR_PRECOMPILE_ADDRESS, slot, value))
            .collect())
    }

    fn validate_bootstrap(
        &self,
        trusted: &Map<P, Self::Peer>,
        active: Option<&Map<P, Self::Peer>>,
    ) -> Result<(), PolicyError> {
        validate_keys(trusted)?;
        self.validate_voting_keys(trusted)?;
        if let Some(active) = active
            && (active.keys() != trusted.keys()
                || active.values().iter().zip(trusted.values()).any(|(a, b)| {
                    a.network_key != b.network_key || a.voting_roots != b.voting_roots
                }))
        {
            return Err(PolicyError::InvalidCommittee(
                "bootstrap names or keys differ from registry".into(),
            ));
        }
        Ok(())
    }

    async fn activation(
        &self,
        epoch: u64,
        state: &impl StateSnapshot,
    ) -> Result<Option<(u64, B256)>, PolicyError> {
        // A restart reconstructs all retained verifiers from one snapshot.
        let count = u64::try_from(
            state
                .storage(VALIDATOR_PRECOMPILE_ADDRESS, SLOT_UPGRADE_COUNT)
                .await?,
        )
        .map_err(|_| PolicyError::InvalidCommittee("invalid upgrade count".into()))?;
        for back in 1..=UPGRADE_HISTORY {
            let Some(index) = count.checked_sub(back) else {
                return Ok(None);
            };
            let slot = upgrade_slot(index);
            let at = state.storage(VALIDATOR_PRECOMPILE_ADDRESS, slot).await?;
            if at <= U256::from(epoch) {
                let id = state
                    .storage(VALIDATOR_PRECOMPILE_ADDRESS, slot + U256::ONE)
                    .await?;
                return Ok(Some((at.to(), B256::from(id))));
            }
        }
        Err(PolicyError::InvalidCommittee(
            "snapshot is newer than the requested rules".into(),
        ))
    }

    fn voting_profile(&self) -> Option<B256> {
        self.voting.map(|registration| registration.profile)
    }

    fn voting_key(peer: &Self::Peer) -> Option<Bytes> {
        peer.voting_roots.clone()
    }

    fn submission(peer: &Self::Peer) -> Option<&Submission> {
        peer.submission.as_ref()
    }

    fn changes_address(&self, address: Address, slot: U256) -> bool {
        address == VALIDATOR_PRECOMPILE_ADDRESS
            && matches!(slot.as_limbs(), [0 | 1, _, 2, 0] | [0..=7, _, 3, 0])
    }

    async fn validators<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> Result<Map<P, Self::Peer>, PolicyError> {
        // The same root width can describe trees of different heights.
        let read = |slot| state.storage(VALIDATOR_PRECOMPILE_ADDRESS, slot);
        if let Some(profile) = self.voting_profile()
            && read(SLOT_VOTING_LAYOUT).await? != U256::from_be_bytes(profile.0)
        {
            return Err(PolicyError::InvalidCommittee(
                "unexpected voting layout".into(),
            ));
        }

        // The first edit at or after the requested epoch saved its roster.
        // A newer tag in the same bucket means that history was overwritten.
        let mut base = CURRENT_IDS_BASE;
        let mut count_slot = SLOT_COUNT;
        for e in epoch..=epoch.saturating_add(PEER_HISTORY as u64 - 1) {
            let history = History::for_epoch(e);
            let tag = read(history.tag).await?;
            let expected = U256::from(e) + U256::ONE;
            if tag > expected {
                return Err(PolicyError::InvalidCommittee(
                    "epoch predates the registry history".into(),
                ));
            }
            if tag == expected {
                base = history.ids;
                count_slot = history.count;
                break;
            }
        }
        let count = read(count_slot).await?;
        if count.is_zero() || count > U256::from(MAX_VALIDATORS) {
            return Err(PolicyError::InvalidCommittee(format!(
                "invalid count {count} at epoch {epoch}"
            )));
        }

        // Read addresses by stable name even when the active key is in the saved list.
        let count = count.to::<usize>();
        let mut peers = Vec::with_capacity(count);
        for i in 0..count {
            let member = Member::unpack(read(member_id_slot(base, i)).await?);
            let bytes = stored_key(state, member.name).await?;
            let name = P::decode(Copying(bytes.as_slice()))
                .map_err(|e| PolicyError::InvalidCommittee(format!("invalid name {i}: {e}")))?;
            let key = if member.key == member.name {
                bytes
            } else {
                stored_key(state, member.key).await?
            };
            let key = K::decode(Copying(key.as_slice())).map_err(|e| {
                PolicyError::InvalidCommittee(format!("invalid network key {i}: {e}"))
            })?;
            let [ingress, egress] = endpoint_slots(member.name);
            let endpoint = IValidatorManager::Endpoint::from_words([
                read(ingress).await?,
                read(egress).await?,
            ]);
            let first = read(submission::slot(member.name, 0)).await?;
            let count = submission::words(first)?;
            let mut words = Vec::with_capacity(count);
            if count > 0 {
                words.push(first);
                for w in 1..count {
                    words.push(read(submission::slot(member.name, w)).await?);
                }
            }
            let mut peer =
                ValidatorPeer::from_endpoint(key, &endpoint, submission::decode(&words)?)?;
            if let Some(registration) = self.voting {
                peer.voting_roots =
                    voting::read(state, &name.encode(), epoch, registration.width).await?;
            }
            peers.push((name, peer));
        }
        let peers = Map::try_from(peers)
            .map_err(|e| PolicyError::InvalidCommittee(format!("duplicate name: {e}")))?;
        validate_keys(&peers)?;
        Ok(peers)
    }
}

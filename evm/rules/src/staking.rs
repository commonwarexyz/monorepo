//! Voting and secondary peers, epoch keys and live addresses at `0x0200`.

use crate::{CwEvmTypes, VALIDATOR_PRECOMPILE_ADDRESS};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::sol;
use commonware_codec::{Copying, DecodeExt as _, FixedSize};
use commonware_cryptography_wots_c::{
    WotsCKeccakW512,
    consensus::{EpochConfig, EpochRoots},
};
use commonware_utils::{
    Array, Faults, N3f1,
    ordered::{Map, Set},
};
use evm2::precompiles::{Precompile, PrecompileFn, PrecompileId};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
};

mod manager;
pub mod signals;
mod submission;
pub mod voting;

pub use submission::Submission;

/// Each epoch can have this many validators and this many secondary peers.
pub const MAX_ROSTER_SIZE: usize = 256;

/// Lookup counts both rosters and the local node, even when it belongs to neither.
pub const PEER_SET_LIMIT: usize = 2 * MAX_ROSTER_SIZE + 1;

/// Number of consecutive peer sets retained by the validator network.
pub const PEER_HISTORY: usize = 4;

/// Committees of at least this size at genesis use erasure coding.
pub const MIN_CODED_VALIDATORS: usize = 4;

/// Registry words per key, including its length.
pub const VALIDATOR_KEY_WORDS: u64 = 64;
const MAX_KEY_BYTES: usize = ((VALIDATOR_KEY_WORDS - 1) * 32) as usize;

const SLOT_ADMIN: U256 = U256::from_limbs([0, 0, 0, 0]);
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

// A secondary edit must leave voting indices and their signed access lists intact.
//
//                count    pending IDs    history buckets
// validators        1       0x1000       0 .. PEER_HISTORY
// secondaries       2       0x1100       PEER_HISTORY .. 2 * PEER_HISTORY
#[derive(Clone, Copy, PartialEq, Eq)]
struct Roster {
    count: U256,
    ids: u64,
    first_bucket: u64,
}

const VALIDATORS: Roster = Roster {
    count: U256::from_limbs([1, 0, 0, 0]),
    ids: 0x1000,
    first_bucket: 0,
};
const SECONDARIES: Roster = Roster {
    count: U256::from_limbs([2, 0, 0, 0]),
    ids: VALIDATORS.ids + MAX_ROSTER_SIZE as u64,
    first_bucket: PEER_HISTORY as u64,
};

// The first edit in epoch e saves the IDs active in e. The next edit
// in that bucket is at least PEER_HISTORY epochs later.
//
//   bucket e % PEER_HISTORY     [e + 1 | count | (name ID, key ID, role) ...]
//   current                     [(name ID, key ID, role) ...]
//                                      |       |
//                               live address   immutable key
struct History {
    tag: U256,
    count: U256,
    ids: u64,
}

impl History {
    const BASE: u64 = 0x2000;
    const WIDTH: u64 = MAX_ROSTER_SIZE as u64 + 2;

    fn contains(slot: U256) -> bool {
        let end = Self::BASE + 2 * PEER_HISTORY as u64 * Self::WIDTH;
        (U256::from(Self::BASE)..U256::from(end)).contains(&slot)
    }
}

impl Roster {
    const fn history(self, epoch: u64) -> History {
        let index = self.first_bucket + epoch % PEER_HISTORY as u64;
        let base = History::BASE + index * History::WIDTH;
        History {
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
        /// Secondary peers authenticate on the network without a voting seat.
        function getSecondaries() external view returns (bytes[]);
        function isSecondary(bytes name) external view returns (bool);
        function addSecondary(bytes name, bytes networkKey, Endpoint endpoint) external;
        function removeSecondary(bytes name) external;
        /// Eligibility in the pending roster, effective at the next epoch.
        function isProposer(bytes name) external view returns (bool);
        function setProposer(bytes name, bool proposer) external;
        function getPeer(bytes name) external view returns (bytes networkKey, Endpoint endpoint);
        /// An empty host and port zero mean there is no public relay.
        function getSubmission(bytes name) external view returns (string host, uint16 port);
        function setSubmission(bytes name, string host, uint16 port) external;
        function setAdmin(address newAdmin) external;
        function addValidator(bytes name, bytes networkKey, Endpoint endpoint, bool proposer, string host, uint16 port) external;
        function removeValidator(bytes name) external;
        function setNetworkKey(bytes name, bytes networkKey) external;
        function setAddress(bytes name, Endpoint endpoint) external;
        /// Each byte string concatenates one fixed-width encoding per endpoint.
        function setValidators(bytes names, bytes networkKeys, Endpoint[] endpoints, bool[] proposers) external;
    }
}

/// Network credentials for one stable name. Only voters can carry consensus metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorPeer<K> {
    /// Key used by the epoch's named handshake suite.
    pub network_key: K,
    /// Socket other validators dial.
    pub ingress: SocketAddr,
    /// Source IP other validators accept.
    pub egress: IpAddr,
    /// Eligible for leadership in this epoch. Always false for secondary peers.
    pub proposer: bool,
    /// Optional public relay for a proposer. Its address never authorizes a P2P connection.
    pub submission: Option<Submission>,
    /// Voting roots for this epoch. A voter without roots uses its stateless key.
    pub voting_roots: Option<Bytes>,
}

impl<K: Array> ValidatorPeer<K> {
    /// A proposer that uses the same IP in both directions.
    pub const fn symmetric(network_key: K, ingress: SocketAddr) -> Self {
        Self {
            network_key,
            ingress,
            egress: ingress.ip(),
            proposer: true,
            submission: None,
            voting_roots: None,
        }
    }

    /// A record for [`AdminValidatorPolicy::with_secondaries`]. The roster
    /// in which the name is registered determines its voting rights.
    pub const fn secondary(network_key: K, ingress: SocketAddr) -> Self {
        let mut peer = Self::symmetric(network_key, ingress);
        peer.proposer = false;
        peer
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

    /// Encode an admin transaction that adds a voting seat.
    pub fn validator_registration(&self, name: &impl Array) -> IValidatorManager::addValidatorCall {
        IValidatorManager::addValidatorCall {
            name: Bytes::copy_from_slice(&name.encode()),
            networkKey: Bytes::copy_from_slice(&self.network_key.encode()),
            endpoint: self.endpoint(),
            proposer: self.proposer,
            host: self
                .submission
                .as_ref()
                .map_or_else(String::new, |s| s.host().to_owned()),
            port: self.submission.as_ref().map_or(0, Submission::port),
        }
    }

    /// Encode an admin transaction that grants only network access.
    pub fn secondary_registration(&self, name: &impl Array) -> IValidatorManager::addSecondaryCall {
        IValidatorManager::addSecondaryCall {
            name: Bytes::copy_from_slice(&name.encode()),
            networkKey: Bytes::copy_from_slice(&self.network_key.encode()),
            endpoint: self.endpoint(),
        }
    }

    fn from_endpoint(
        network_key: K,
        endpoint: &IValidatorManager::Endpoint,
        proposer: bool,
        submission: Option<Submission>,
    ) -> Result<Self, PolicyError> {
        let (ingress, egress) = endpoint.addresses()?;
        Ok(Self {
            network_key,
            ingress,
            egress,
            proposer,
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
    proposer: bool,
}

impl Member {
    const fn pack(self) -> U256 {
        // The third limb marks a non-proposer. A zero word is also the
        // valid first entry when both dictionary IDs are zero.
        U256::from_limbs([self.name, self.key, (!self.proposer) as u64, 0])
    }

    const fn unpack(word: U256) -> Self {
        Self {
            name: word.as_limbs()[0],
            key: word.as_limbs()[1],
            proposer: word.as_limbs()[2] == 0,
        }
    }
}

// At least one leader in a full rotation must be honest even if every
// faulty validator is eligible to propose.
fn enough_proposers(roles: impl ExactSizeIterator<Item = bool>) -> bool {
    let Some(n) = NonZeroU32::new(roles.len() as u32) else {
        return false;
    };
    roles.filter(|&proposer| proposer).count() > N3f1::max_faults(n) as usize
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

/// The two disjoint sets authenticated by the network for one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochPeers<N, P> {
    /// The voting committee, including every eligible proposer.
    pub validators: Map<N, P>,
    /// Peers with network access only.
    pub secondaries: Map<N, P>,
}

impl<N, P> EpochPeers<N, P> {
    /// A voting committee with no additional peers.
    pub fn new(validators: Map<N, P>) -> Self {
        Self {
            validators,
            secondaries: Map::default(),
        }
    }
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

    /// Resolve only the names and credentials that may vote in `epoch`.
    fn validators<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> impl Future<Output = Result<Map<P, Self::Peer>, PolicyError>> + Send;

    /// Resolve the same voters as [`Self::validators`] plus any secondary peers.
    /// Startup reads the latest [`PEER_HISTORY`] epochs from a single snapshot.
    fn peers(
        &self,
        epoch: u64,
        state: &impl StateSnapshot,
    ) -> impl Future<Output = Result<EpochPeers<P, Self::Peer>, PolicyError>> + Send {
        async move { self.validators(epoch, state).await.map(EpochPeers::new) }
    }

    /// Check trusted input before connecting, and again against the synced roster.
    /// Policies with separate handshake keys must also compare those keys.
    fn validate_bootstrap(
        &self,
        trusted: &EpochPeers<P, Self::Peer>,
        active: Option<&EpochPeers<P, Self::Peer>>,
    ) -> Result<(), PolicyError> {
        if let Some(peers) = active
            && (peers.validators.keys() != trusted.validators.keys()
                || peers.secondaries.keys() != trusted.secondaries.keys()
                || peers
                    .validators
                    .values()
                    .iter()
                    .zip(trusted.validators.values())
                    .any(|(a, b)| {
                        Self::is_proposer(a) != Self::is_proposer(b)
                            || Self::voting_key(a) != Self::voting_key(b)
                    }))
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

    /// Whether this voter participates in the epoch's leader rotation.
    /// Eligibility must remain fixed for the entire epoch.
    fn is_proposer(_peer: &Self::Peer) -> bool {
        true
    }

    /// Public transaction relay for this proposer, if the chain supports submission.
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
    genesis: Arc<EpochPeers<P, ValidatorPeer<K>>>,
    voting: Option<Registration>,
    signals: Option<PrecompileFn<CwEvmTypes>>,
}

impl<P: Array, K: Array> AdminValidatorPolicy<P, K> {
    /// The admin may be a wallet or a contract. The zero address disables edits.
    pub fn new(admin: Address, validators: Map<P, ValidatorPeer<K>>) -> Self {
        Self {
            admin,
            genesis: Arc::new(EpochPeers::new(validators)),
            voting: None,
            signals: None,
        }
    }

    /// Set the network-only peers at genesis. Leave proposer eligibility,
    /// voting roots and transaction submission disabled on each entry.
    pub fn with_secondaries(mut self, peers: Map<P, ValidatorPeer<K>>) -> Self {
        Arc::make_mut(&mut self.genesis).secondaries = peers;
        self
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
    peers: &EpochPeers<P, ValidatorPeer<K>>,
) -> Result<(), PolicyError> {
    let EpochPeers {
        validators,
        secondaries,
    } = peers;
    if validators.is_empty() || validators.len() > MAX_ROSTER_SIZE {
        return Err(PolicyError::InvalidCommittee(
            "invalid validator count".into(),
        ));
    }
    if !enough_proposers(validators.values().iter().map(|p| p.proposer)) {
        return Err(PolicyError::InvalidCommittee("too few proposers".into()));
    }
    if secondaries.len() > MAX_ROSTER_SIZE {
        return Err(PolicyError::InvalidCommittee(
            "too many secondary peers".into(),
        ));
    }
    for (name, peer) in secondaries {
        if validators.position(name).is_some() || peer.proposer || peer.voting_roots.is_some() {
            return Err(PolicyError::InvalidCommittee(
                "secondary peer has a voting role or credentials".into(),
            ));
        }
    }
    let mut keys = BTreeSet::new();
    for peer in validators.values().iter().chain(secondaries.values()) {
        if !peer.proposer && peer.submission.is_some() {
            return Err(PolicyError::InvalidCommittee(
                "only proposers can register a submission endpoint".into(),
            ));
        }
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
        self.validate_voting_keys(&self.genesis.validators)?;
        let count = self.genesis.validators.len();
        let minimum = if count >= MIN_CODED_VALIDATORS {
            MIN_CODED_VALIDATORS
        } else {
            1
        };
        let mut slots = vec![
            (SLOT_MIN_COUNT, U256::from(minimum)),
            (SLOT_ADMIN, U256::from_be_bytes(self.admin.into_word().0)),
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
        for (roster, peers) in [
            (VALIDATORS, &self.genesis.validators),
            (SECONDARIES, &self.genesis.secondaries),
        ] {
            if peers.is_empty() {
                continue;
            }
            slots.push((roster.count, U256::from(peers.len())));
            for (index, (name, peer)) in peers.iter_pairs().enumerate() {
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
                    proposer: peer.proposer,
                };
                slots.push((member_id_slot(roster.ids, index), member.pack()));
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
        }
        slots.push((SLOT_REGISTRY_COUNT, U256::from(keys.len())));
        Ok(slots
            .into_iter()
            .map(|(slot, value)| (VALIDATOR_PRECOMPILE_ADDRESS, slot, value))
            .collect())
    }

    fn validate_bootstrap(
        &self,
        trusted: &EpochPeers<P, Self::Peer>,
        active: Option<&EpochPeers<P, Self::Peer>>,
    ) -> Result<(), PolicyError> {
        validate_keys(trusted)?;
        self.validate_voting_keys(&trusted.validators)?;
        let matches = |a: &Map<P, ValidatorPeer<K>>, b: &Map<P, ValidatorPeer<K>>| {
            a.keys() == b.keys()
                && a.values().iter().zip(b.values()).all(|(a, b)| {
                    a.network_key == b.network_key
                        && a.voting_roots == b.voting_roots
                        && a.proposer == b.proposer
                })
        };
        if let Some(active) = active
            && (!matches(&active.validators, &trusted.validators)
                || !matches(&active.secondaries, &trusted.secondaries))
        {
            return Err(PolicyError::InvalidCommittee(
                "bootstrap names, roles or keys differ from registry".into(),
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

    fn is_proposer(peer: &Self::Peer) -> bool {
        peer.proposer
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

        let voters = EpochPeers::new(self.read_roster(VALIDATORS, epoch, state).await?);
        validate_keys(&voters)?;
        Ok(voters.validators)
    }

    async fn peers(
        &self,
        epoch: u64,
        state: &impl StateSnapshot,
    ) -> Result<EpochPeers<P, Self::Peer>, PolicyError> {
        let validators = self.validators(epoch, state).await?;
        let secondaries = self.read_roster(SECONDARIES, epoch, state).await?;
        let peers = EpochPeers {
            validators,
            secondaries,
        };
        if !peers.secondaries.is_empty() {
            validate_keys(&peers)?;
        }
        Ok(peers)
    }
}

impl<P: Array, K: Array> AdminValidatorPolicy<P, K> {
    async fn read_roster(
        &self,
        roster: Roster,
        epoch: u64,
        state: &impl StateSnapshot,
    ) -> Result<Map<P, ValidatorPeer<K>>, PolicyError> {
        let read = |slot| state.storage(VALIDATOR_PRECOMPILE_ADDRESS, slot);

        // The first edit at or after the requested epoch saved its roster.
        // A newer tag in the same bucket means that history was overwritten.
        let mut base = roster.ids;
        let mut count_slot = roster.count;
        for e in epoch..=epoch.saturating_add(PEER_HISTORY as u64 - 1) {
            let history = roster.history(e);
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
        if count > U256::from(MAX_ROSTER_SIZE) {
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
            // A live address for a newly promoted name is invisible to
            // earlier epochs in which that name could not propose.
            let relay = if roster == VALIDATORS && member.proposer {
                let first = read(submission::slot(member.name, 0)).await?;
                let count = submission::words(first)?;
                let mut words = Vec::with_capacity(count);
                if count > 0 {
                    words.push(first);
                    for w in 1..count {
                        words.push(read(submission::slot(member.name, w)).await?);
                    }
                }
                submission::decode(&words)?
            } else {
                None
            };
            let mut peer = ValidatorPeer::from_endpoint(key, &endpoint, member.proposer, relay)?;
            if roster == VALIDATORS
                && let Some(registration) = self.voting
            {
                peer.voting_roots =
                    voting::read(state, &name.encode(), epoch, registration.width).await?;
            }
            peers.push((name, peer));
        }
        Map::try_from(peers)
            .map_err(|e| PolicyError::InvalidCommittee(format!("duplicate name: {e}")))
    }
}

//! Post-quantum and classical consensus + P2P presets.
//!
//! Both examples use [`super::WotsCPreset`] for Keccak-256 votes and signed streams.
//! [`FnDsa512Preset`] and [`MlDsa65Preset`] pair stateless votes with encrypted
//! ML-KEM-768 streams. [`Ed25519Preset`] supports deterministic tests.

use crate::types::{CONSENSUS_NAMESPACE, EvmError, VotingCommitment, block::CodingCommitment};
use alloy_primitives::{B256, Bytes};
use commonware_consensus::{
    simplex::scheme::{Scheme as SimplexScheme, ed25519 as simplex_ed25519, fn_dsa, ml_dsa},
    types::Epoch,
};
use commonware_cryptography::{
    ChaCha20Poly1305, Sha3_256, Signer as _,
    certificate::{Roster, StatefulSigner},
    ed25519, keccak256,
};
use commonware_cryptography_fn_dsa::{self as cw_fndsa, FnDsa512};
use commonware_cryptography_ml_dsa::{self as cw_mldsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_evm_rules::StakingPolicy;
use commonware_parallel::Strategy;
use commonware_stream::{SakeCups, cups, sake};
use commonware_utils::{
    Array,
    ordered::{BiMap, Map},
};
use std::time::Duration;

/// `SakeCups` post-quantum transport paired with its `Named` ML-KEM-768 cups entry.
pub type PqTransportPair<P, S> = (
    SakeCups<P, ChaCha20Poly1305, S>,
    cups::Entry<sake::Named<P, MlKem768, Sha3_256>>,
);

/// Voting keys for exactly one epoch of one chain, in Simplex participant order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Committee<P: Array> {
    /// Chain ID used to authenticate this assignment.
    pub chain_id: u64,
    /// Epoch in which the votes are valid.
    pub epoch: Epoch,
    /// Each name has one seat. The host's scheme interprets the optional public key.
    pub members: Map<P, Option<Bytes>>,
}

impl<P: Array> Committee<P> {
    /// Extract the same vote keys from genesis, a trusted roster or authenticated storage.
    pub fn from_peers<T: StakingPolicy<P>>(
        chain_id: u64,
        epoch: Epoch,
        peers: &Map<P, T::Peer>,
    ) -> Self {
        Self {
            chain_id,
            epoch,
            members: peers.map_values(|_, peer| T::voting_key(peer)),
        }
    }
}

/// Derive a light-client checkpoint from an authenticated committee.
pub type Checkpoint<P> = fn(&Committee<P>) -> Result<VotingCommitment, EvmError>;

/// Builds a Simplex consensus signing/verifying scheme for a given epoch committee.
pub trait SchemeBuilder: Clone + Send + Sync + 'static {
    /// Stable routing name. Each epoch can bind it to a new voting key.
    type Name: Array;
    /// Simplex signing/verifying scheme type.
    type Scheme: SimplexScheme<keccak256::Digest, Name = Self::Name>
        + SimplexScheme<CodingCommitment<Self::Name>>
        + StatefulSigner<Name = Self::Name>
        + Roster<Name = Self::Name>;

    /// Returns this node's routing name.
    fn name(&self) -> Self::Name;

    /// Returns a signer or observer for this exact epoch and committee.
    /// Clones of a stateful signer must share their one-time key counter.
    fn build(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError>;

    /// Verify sync and historical certificates without consuming local signing state.
    fn verifier(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError> {
        self.build(committee)
    }

    /// Registration profile and checkpoint function for schemes with epoch commitments.
    fn voting() -> Option<(B256, Checkpoint<Self::Name>)> {
        None
    }
}

/// Consensus preset using **FN-DSA-512** (Falcon-512, ALPHA / pre-FIPS 206)
/// for compact Simplex certificates and **ML-KEM-768** (`BETA`) + `ChaCha20Poly1305` for P2P.
#[derive(Clone)]
pub struct FnDsa512Preset {
    signer: cw_fndsa::PrivateKey<FnDsa512>,
    namespace: Vec<u8>,
}

impl FnDsa512Preset {
    /// Creates a new FN-DSA-512 consensus preset using the default consensus namespace.
    pub fn new(signer: cw_fndsa::PrivateKey<FnDsa512>) -> Self {
        Self {
            signer,
            namespace: CONSENSUS_NAMESPACE.to_vec(),
        }
    }

    /// Overrides the Simplex signing namespace.
    pub fn with_namespace(mut self, namespace: impl Into<Vec<u8>>) -> Self {
        self.namespace = namespace.into();
        self
    }

    /// Builds the matching `SakeCups` Named (`cups::Version::V1`) post-quantum P2P transport
    /// (`FnDsa512` + `MlKem768` + `ChaCha20Poly1305`).
    pub fn p2p_transport<S: Strategy>(
        &self,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
        strategy: S,
    ) -> PqTransportPair<cw_fndsa::PublicKey<FnDsa512>, S> {
        let pk = self.signer.public_key();
        let identity = sake::Identity::new(pk).with::<Sha3_256>(self.signer.clone(), MlKem768);
        let transport = SakeCups::new(sake::Sake::new(
            identity,
            synchrony_bound,
            max_handshake_age,
            strategy,
        ));
        let entry = transport.named(MlKem768, 0u8, cups::Version::V1);
        (transport, entry)
    }
}

impl SchemeBuilder for FnDsa512Preset {
    type Name = cw_fndsa::PublicKey<FnDsa512>;
    type Scheme = fn_dsa::Scheme<cw_fndsa::PublicKey<FnDsa512>, FnDsa512>;

    fn name(&self) -> Self::Name {
        self.signer.public_key()
    }

    fn build(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError> {
        let map = BiMap::try_from(
            committee
                .members
                .keys()
                .iter()
                .map(|pk| (pk.clone(), pk.clone()))
                .collect::<Vec<_>>(),
        )
        .expect("unique set yields valid BiMap");
        Ok(
            Self::Scheme::signer(&self.namespace, map.clone(), self.signer.clone())
                .unwrap_or_else(|| Self::Scheme::verifier(&self.namespace, map)),
        )
    }
}

/// Finalized NIST FIPS 204 (`BETA`) Post-Quantum consensus preset using **ML-DSA-65** +
/// **ML-KEM-768** `SakeCups` Named (`cups::Version::V1`) P2P.
#[derive(Clone)]
pub struct MlDsa65Preset {
    signer: cw_mldsa::PrivateKey<MlDsa65>,
    namespace: Vec<u8>,
}

impl MlDsa65Preset {
    /// Creates a new ML-DSA-65 consensus preset using the default consensus namespace.
    pub fn new(signer: cw_mldsa::PrivateKey<MlDsa65>) -> Self {
        Self {
            signer,
            namespace: CONSENSUS_NAMESPACE.to_vec(),
        }
    }

    /// Overrides the Simplex signing namespace.
    pub fn with_namespace(mut self, namespace: impl Into<Vec<u8>>) -> Self {
        self.namespace = namespace.into();
        self
    }

    /// Builds the matching `SakeCups` Named (`cups::Version::V1`) post-quantum P2P transport
    /// (`MlDsa65` + `MlKem768` + `ChaCha20Poly1305`).
    pub fn p2p_transport<S: Strategy>(
        &self,
        synchrony_bound: Duration,
        max_handshake_age: Duration,
        strategy: S,
    ) -> PqTransportPair<cw_mldsa::PublicKey<MlDsa65>, S> {
        let pk = self.signer.public_key();
        let identity = sake::Identity::new(pk).with::<Sha3_256>(self.signer.clone(), MlKem768);
        let transport = SakeCups::new(sake::Sake::new(
            identity,
            synchrony_bound,
            max_handshake_age,
            strategy,
        ));
        let entry = transport.named(MlKem768, 0u8, cups::Version::V1);
        (transport, entry)
    }
}

impl SchemeBuilder for MlDsa65Preset {
    type Name = cw_mldsa::PublicKey<MlDsa65>;
    type Scheme = ml_dsa::Scheme<cw_mldsa::PublicKey<MlDsa65>, MlDsa65>;

    fn name(&self) -> Self::Name {
        self.signer.public_key()
    }

    fn build(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError> {
        let map = BiMap::try_from(
            committee
                .members
                .keys()
                .iter()
                .map(|pk| (pk.clone(), pk.clone()))
                .collect::<Vec<_>>(),
        )
        .expect("unique set yields valid BiMap");
        Ok(
            Self::Scheme::signer(&self.namespace, map.clone(), self.signer.clone())
                .unwrap_or_else(|| Self::Scheme::verifier(&self.namespace, map)),
        )
    }
}

/// Classical Ed25519 consensus preset (ideal for fast local deterministic simulations).
#[derive(Clone)]
pub struct Ed25519Preset {
    signer: ed25519::PrivateKey,
    namespace: Vec<u8>,
}

impl Ed25519Preset {
    /// Creates a new Ed25519 consensus preset using the default consensus namespace.
    pub fn new(signer: ed25519::PrivateKey) -> Self {
        Self {
            signer,
            namespace: CONSENSUS_NAMESPACE.to_vec(),
        }
    }

    /// Overrides the Simplex signing namespace.
    pub fn with_namespace(mut self, namespace: impl Into<Vec<u8>>) -> Self {
        self.namespace = namespace.into();
        self
    }
}

impl SchemeBuilder for Ed25519Preset {
    type Name = ed25519::PublicKey;
    type Scheme = simplex_ed25519::Scheme<ed25519::PublicKey>;

    fn name(&self) -> Self::Name {
        self.signer.public_key()
    }

    fn build(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError> {
        let map = BiMap::try_from(
            committee
                .members
                .keys()
                .iter()
                .map(|pk| (pk.clone(), pk.clone()))
                .collect::<Vec<_>>(),
        )
        .expect("unique set yields valid BiMap");
        Ok(
            Self::Scheme::signer(&self.namespace, map.clone(), self.signer.clone())
                .unwrap_or_else(|| Self::Scheme::verifier(&self.namespace, map)),
        )
    }
}

//! Post-quantum and classical consensus + P2P presets.
//!
//! - [`FnDsa512Preset`]: Default PQ validator preset (**FN-DSA-512** consensus + **ML-KEM-768**
//!   `SakeCups` Named (`cups::Version::V1`) P2P). Compact certificates (22.6 KB at `n=50`); note
//!   `fn-dsa` is ALPHA and pre-final FIPS 206.
//! - [`MlDsa65Preset`]: Finalized **NIST FIPS 204** (`BETA`) PQ preset (**ML-DSA-65** consensus +
//!   **ML-KEM-768** `SakeCups` Named P2P) — one-line drop-in swap.
//! - [`Ed25519Preset`]: Classical Ed25519 preset for fast deterministic unit testing.

use crate::types::{CONSENSUS_NAMESPACE, EvmError, block::CodingCommitment};
use commonware_consensus::{
    simplex::scheme::{Scheme as SimplexScheme, ed25519 as simplex_ed25519, fn_dsa, ml_dsa},
    types::Epoch,
};
use commonware_cryptography::{
    ChaCha20Poly1305, Sha3_256, Signer as _, blake3,
    certificate::{Roster, StatefulSigner},
    ed25519,
};
use commonware_cryptography_fn_dsa::{self as cw_fndsa, FnDsa512};
use commonware_cryptography_ml_dsa::{self as cw_mldsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_cryptography_wots_c::consensus::EpochCommitment;
use commonware_parallel::Strategy;
use commonware_stream::{SakeCups, cups, sake};
use commonware_utils::{
    Array,
    ordered::{BiMap, Set},
};
use std::{sync::Arc, time::Duration};

/// `SakeCups` post-quantum transport paired with its `Named` ML-KEM-768 cups entry.
pub type PqTransportPair<P, S> = (
    SakeCups<P, ChaCha20Poly1305, S>,
    cups::Entry<sake::Named<P, MlKem768, Sha3_256>>,
);

/// Builds a Simplex consensus signing/verifying scheme for a given epoch committee.
pub trait SchemeBuilder: Clone + Send + Sync + 'static {
    /// Stable routing name. Each epoch can bind it to a new voting key.
    type Name: Array;
    /// Simplex signing/verifying scheme type.
    type Scheme: SimplexScheme<blake3::Digest, Name = Self::Name>
        + SimplexScheme<CodingCommitment<Self::Name>>
        + StatefulSigner<Name = Self::Name>
        + Roster<Name = Self::Name>;

    /// Returns this node's routing name.
    fn name(&self) -> Self::Name;

    /// Returns a signer or observer for this exact epoch and committee.
    /// Clones of a stateful signer must share their one-time key counter.
    fn build(&self, epoch: Epoch, participants: Set<Self::Name>) -> Result<Self::Scheme, EvmError>;

    /// Commitments introduced by genesis and successive epoch boundaries.
    fn voting_commitments(
        &self,
        _blocks_per_epoch: u64,
    ) -> Result<Arc<[EpochCommitment<blake3::Digest>]>, EvmError> {
        Ok(Arc::default())
    }
}

/// Default Post-Quantum consensus preset using **FN-DSA-512** (Falcon-512, ALPHA / pre-FIPS 206)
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

    fn build(&self, _: Epoch, participants: Set<Self::Name>) -> Result<Self::Scheme, EvmError> {
        let map = BiMap::try_from(
            participants
                .into_iter()
                .map(|pk| (pk.clone(), pk))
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

    fn build(&self, _: Epoch, participants: Set<Self::Name>) -> Result<Self::Scheme, EvmError> {
        let map = BiMap::try_from(
            participants
                .into_iter()
                .map(|pk| (pk.clone(), pk))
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

    fn build(&self, _: Epoch, participants: Set<Self::Name>) -> Result<Self::Scheme, EvmError> {
        let map = BiMap::try_from(
            participants
                .into_iter()
                .map(|pk| (pk.clone(), pk))
                .collect::<Vec<_>>(),
        )
        .expect("unique set yields valid BiMap");
        Ok(
            Self::Scheme::signer(&self.namespace, map.clone(), self.signer.clone())
                .unwrap_or_else(|| Self::Scheme::verifier(&self.namespace, map)),
        )
    }
}

//! Each validator signs next epoch's public roots with its stable identity.
//! The validator registry commits to those roots in finalized state.
//!
//! ```text
//!     epoch e                  last(e)                 epoch e + 1
//!   register(e + 1) ----> checkpoint(roots, names) --> WOTS+C or SLH-DSA
//! ```
//!
//! Keep the voter journal with the secret seed. After losing the journal,
//! disable the tree for the rest of the epoch. Reusing a slot is unsafe.

use super::{
    SchemeBuilder,
    presets::{Checkpoint, Committee},
};
use crate::types::{EvmError, VotingCommitment, shard::ShardHash};
use alloy_primitives::B256;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::{
    simplex::scheme::wots_c::fallback::{self, Policy, Registration},
    types::Epoch,
};
use commonware_cryptography::{
    ChaCha20Poly1305, Hasher as _, Secret, Signer,
    handshake::sake::authentication::{Authentication, Keys},
};
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCKeccakW512,
    consensus::{EpochConfig, EpochRoots, EpochTree},
};
use commonware_evm_rules::staking::voting;
pub use commonware_evm_rules::staking::voting::{Identity, IdentityKey};
use commonware_parallel::{Sequential, Strategy};
use commonware_stream::{SakeSips, sake, sips};
use commonware_stream_wots_c::Chains;
use commonware_utils::{ordered::Map, sync::Mutex};
use std::{sync::Arc, time::Duration};

/// Block budget for the default voting tree.
pub const EPOCH_LENGTH: u64 = WotsCPreset::<VoteTree>::MAX_BLOCKS_PER_EPOCH;
/// 64 roots of 4,096 slots each cover 262,144 votes.
pub type VoteTree = TreeLayout<64, 12>;
/// Small tree for local demos and short-epoch simulations.
pub type ShortTree = TreeLayout<4, 8>;
/// Short-epoch block budget with the same reserve as the default layout.
pub const SHORT_EPOCH_LENGTH: u64 = WotsCPreset::<ShortTree>::MAX_BLOCKS_PER_EPOCH;
/// Each registered validator has exactly one seat, regardless of its signing method.
pub type Scheme<E = VoteTree> = fallback::Scheme<Identity, WotsCKeccakW512, E, IdentityKey>;

type Roster<E> = Map<Identity, Registration<WotsCKeccakW512, E, Identity>>;

type Chain = Chains<WotsCKeccakW512>;

/// WOTS+C records with a chunked Keccak-256 commitment to the framed bytes.
/// SAKE authenticates the suite. SIPS provides the directional namespace.
pub struct Records;

impl Keys for Records {
    const DOMAIN: &'static [u8] = b"_COMMONWARE_EVM_KECCAK_WOTS_C_RECORD_V1";
    const PARAMETERS: &'static [u8] = Chain::PARAMETERS;
    type Signer = <Chain as Keys>::Signer;
    type Verifier = <Chain as Keys>::Verifier;
    type Key = <Chain as Keys>::Key;
    type Signature = <Chain as Keys>::Signature;

    fn generate(rng: impl rand_core::CryptoRng) -> (Self::Signer, Self::Key) {
        Chain::generate(rng)
    }

    fn verifier(key: Self::Key) -> Self::Verifier {
        Chain::verifier(key)
    }

    fn sign(
        signer: Self::Signer,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Option<(Self::Signer, Self::Signature)> {
        let body = ShardHash::hash(parts);
        Chain::sign(signer, namespace, &[&body])
    }

    fn prepare(signer: &mut Self::Signer) {
        Chain::prepare(signer);
    }

    fn verify(
        verifier: Self::Verifier,
        namespace: &[u8],
        message: &[u8],
        signature: &Self::Signature,
    ) -> Option<Self::Verifier> {
        let body = ShardHash::hash(&[message]);
        Chain::verify(verifier, namespace, &body, signature)
    }
}

/// SIPS signs each direction independently. Records are sent in cleartext.
pub type Transport<S, N = Identity> = SakeSips<N, ChaCha20Poly1305, Records, S>;
/// Peer identities for the authenticated WOTS+C record suite.
pub type Entry = sips::Entry<sake::Named<Identity, Authentication<Records>, Keccak256>>;

/// Namespace used for votes, certificates and their light proofs.
pub fn namespace(chain_id: u64) -> Vec<u8> {
    [
        b"_COMMONWARE_EVM_WOTS_C_KECCAK_W512_SLH_DSA_SHAKE_128F_CONSENSUS".as_slice(),
        &chain_id.to_be_bytes(),
    ]
    .concat()
}

fn derive(seed: &Secret<[u8; 32]>, label: &[u8; 16]) -> [u8; 32] {
    seed.expose(|secret| Keccak256::hash(&[b"_COMMONWARE_EVM_WOTS_C_VOTE_SEED", secret, label]).0)
}

/// Build a validator's public voting roots locally. Use an independent
/// private seed for each deployment and keep it off chain.
pub fn roots<E: EpochConfig>(
    seed: &Secret<[u8; 32]>,
    chain_id: u64,
    name: &Identity,
    epoch: Epoch,
    strategy: &impl Strategy,
) -> EpochRoots<WotsCKeccakW512, E> {
    let label = voting::label::<E>(chain_id, name, epoch.get());
    EpochTree::build_parallel(derive(seed, &label), label, strategy).roots()
}

/// Builds a SAKE identity for WOTS+C streams. The caller owns the listener,
/// peer set and channels and can supply a different transport.
pub fn transport<N: commonware_utils::Array, S: Strategy>(
    name: N,
    signer: IdentityKey,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
    strategy: S,
) -> (Transport<S, N>, Entry) {
    let identity =
        sake::Identity::new(name).with::<Keccak256>(signer, Authentication::<Records>::default());
    let transport = SakeSips::new(sake::Sake::new(
        identity,
        synchrony_bound,
        max_handshake_age,
        strategy,
    ));
    let entry = transport.sips::<Identity, Keccak256>(0);
    (transport, entry)
}

/// One live signer shared by all clones. Historical verification never opens a tree.
#[derive(Clone)]
pub struct WotsCPreset<E: EpochConfig = VoteTree> {
    name: Identity,
    key: Option<IdentityKey>,
    seed: Option<Secret<[u8; 32]>>,
    active: Arc<Mutex<Option<Active<E>>>>,
}

struct Active<E: EpochConfig> {
    committee: Committee<Identity>,
    scheme: Scheme<E>,
}

impl<E: EpochConfig> WotsCPreset<E> {
    /// Two votes per successful view leave half the keys for extra attempts.
    pub const MAX_BLOCKS_PER_EPOCH: u64 = E::SLOTS as u64 / 4;

    /// Use the stable key for fallback. Pass no seed to keep signing after
    /// losing the tree. Never reopen a tree without recovering its spent slots.
    pub fn new(key: IdentityKey, seed: Option<Secret<[u8; 32]>>) -> Self {
        Self {
            name: key.public_key(),
            key: Some(key),
            seed,
            active: Arc::default(),
        }
    }

    /// Verify blocks without keeping a private validator key.
    pub fn observer(name: Identity) -> Self {
        Self {
            name,
            key: None,
            seed: None,
            active: Arc::default(),
        }
    }

    fn roster(committee: &Committee<Identity>) -> Result<Roster<E>, EvmError> {
        committee.members.try_map_values(|name, bytes| {
            let roots = bytes
                .as_ref()
                .map(|bytes| EpochRoots::decode(Copying(bytes)))
                .transpose()
                .map_err(|_| EvmError::Config("invalid voting roots".into()))?;
            if let Some(roots) = &roots
                && roots.label
                    != voting::label::<E>(committee.chain_id, name, committee.epoch.get())
            {
                return Err(EvmError::Config(
                    "voting roots belong to another validator, chain or epoch".into(),
                ));
            }
            Ok(Registration {
                wots: roots,
                fallback: name.clone(),
            })
        })
    }

    /// Recompute both commitments using only public information.
    pub fn checkpoint(committee: &Committee<Identity>) -> Result<VotingCommitment, EvmError> {
        Self::verify_only(committee)?
            .prover(&Sequential)
            .map(|prover| prover.checkpoint())
            .ok_or_else(|| EvmError::Config("invalid voting checkpoint".into()))
    }

    fn verify_only(committee: &Committee<Identity>) -> Result<Scheme<E>, EvmError> {
        Scheme::<E>::verifier(
            &namespace(committee.chain_id),
            committee.epoch,
            Policy::Counter,
            Self::roster(committee)?,
        )
        .ok_or_else(|| EvmError::Config("invalid voting roster".into()))
    }
}

impl<E: EpochConfig> SchemeBuilder for WotsCPreset<E> {
    type Name = Identity;
    type Scheme = Scheme<E>;

    fn name(&self) -> Self::Name {
        self.name.clone()
    }

    fn verifier(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError> {
        Self::verify_only(committee)
    }

    fn build(&self, committee: &Committee<Self::Name>) -> Result<Self::Scheme, EvmError> {
        // An observer or a validator outside the committee needs no signing state.
        let Some(key) = self
            .key
            .as_ref()
            .filter(|_| committee.members.get_value(&self.name).is_some())
        else {
            return Self::verify_only(committee);
        };

        // A second request for the same epoch must not create a fresh counter.
        let mut active = self.active.lock();
        if let Some(current) = active.as_ref() {
            if current.committee == *committee {
                return Ok(current.scheme.clone());
            }
            if current.committee.epoch >= committee.epoch
                || current.committee.chain_id != committee.chain_id
            {
                return Err(EvmError::Config(
                    "cannot replace an active voting tree".into(),
                ));
            }
        }

        // Only the local participant opens a tree. A missed registration keeps
        // the same signer index and uses the stable key for the whole epoch.
        let roster = Self::roster(committee)?;
        let roots = roster.get_value(&self.name).expect("member").wots.clone();
        let tree = match (&self.seed, roots) {
            (Some(seed), Some(roots)) => Some(
                EpochTree::from_roots(derive(seed, &roots.label), roots).ok_or_else(|| {
                    EvmError::Config("vote seed differs from registered roots".into())
                })?,
            ),
            _ => None,
        };
        let scheme = Scheme::<E>::signer(
            &namespace(committee.chain_id),
            committee.epoch,
            Policy::Counter,
            roster,
            tree,
            key.clone(),
        )
        .ok_or_else(|| EvmError::Config("invalid voting roster".into()))?;
        *active = Some(Active {
            committee: committee.clone(),
            scheme: scheme.clone(),
        });
        Ok(scheme)
    }

    fn voting() -> Option<(B256, Checkpoint<Self::Name>)> {
        Some((voting::profile::<E>(), Self::checkpoint))
    }
}

#[cfg(test)]
mod tests;

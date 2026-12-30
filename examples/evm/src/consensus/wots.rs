//! Hash-based validator keys and stream authentication.
//!
//! Each validator publishes four roots per epoch. Each root covers 256
//! one-time votes. The host authenticates the schedule before startup.
//!
//! ```text
//! genesis       epoch 0              epoch 1
//! roots 0  ->   votes 0, roots 1 ->  votes 1, roots 2
//! ```
//!
//! Keep the Simplex journal with the local vote seed. A node that has lost
//! its journal must retire the affected trees before signing again.

use super::SchemeBuilder;
use crate::types::EvmError;
use commonware_consensus::{simplex::scheme::wots_c, types::Epoch};
use commonware_cryptography::{
    ChaCha20Poly1305, Hasher as _, PublicKey, Secret, blake3, certificate::Roster as _,
    handshake::sake::authentication::Authentication,
};
use commonware_cryptography_blake3::Blake3;
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaBlake3_128f};
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCBlake3W512,
    consensus::{EpochCommitment, EpochRoots, EpochTree},
};
use commonware_parallel::{Sequential, Strategy};
use commonware_stream::{SakeSips, sake, sips};
use commonware_stream_wots_c::Chains;
use commonware_utils::ordered::{BiMap, Set};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

/// At two votes per successful view, half the tree remains for extra attempts.
pub const EPOCH_LENGTH: u64 = 256;
/// Validator name authenticated by the stream handshake.
pub type Identity = slh::PublicKey<SlhDsaBlake3_128f>;
/// Private handshake key. It never signs a consensus vote.
pub type IdentityKey = slh::PrivateKey<SlhDsaBlake3_128f>;
/// Four independent roots with eight sibling hashes per vote.
pub type VoteTree = TreeLayout<4, 8>;
/// Public voting material for a single epoch.
pub type Committee<N = Identity> = BiMap<N, EpochRoots<WotsCBlake3W512, VoteTree>>;
/// Simplex signs in journal order with one distinct tree per epoch.
pub type Scheme<N = Identity> = wots_c::Scheme<N, WotsCBlake3W512, VoteTree>;

type Records = Chains<WotsCBlake3W512>;
/// SIPS signs each direction independently. Records are sent in cleartext.
pub type Transport<S, N = Identity> = SakeSips<N, ChaCha20Poly1305, Records, S>;
/// Peer identities for the authenticated WOTS+C record suite.
pub type Entry = sips::Entry<sake::Named<Identity, Authentication<Records>, Blake3>>;

const NAMESPACE: &[u8] = b"_COMMONWARE_EVM_WOTS_C_BLAKE3_W512_CONSENSUS";

fn derive<N: PublicKey>(seed: &Secret<[u8; 32]>, name: &N, epoch: Epoch) -> ([u8; 32], [u8; 16]) {
    let key = seed.expose(|secret| {
        Blake3::hash(&[
            b"_COMMONWARE_EVM_WOTS_C_VOTE_SEED",
            secret,
            name.as_ref(),
            &epoch.get().to_be_bytes(),
        ])
    });
    let label = Blake3::hash(&[b"_COMMONWARE_EVM_WOTS_C_VOTE_LABEL", key.as_ref()]);
    (key.0, *label.first_chunk().expect("32-byte digest"))
}

/// Derives the public roots to distribute to the committee. Use a fresh
/// seed per network, independent of the handshake and all wallet keys.
pub fn roots<N: PublicKey>(
    seed: &Secret<[u8; 32]>,
    name: &N,
    epoch: Epoch,
    strategy: &impl Strategy,
) -> EpochRoots<WotsCBlake3W512, VoteTree> {
    let (key, label) = derive(seed, name, epoch);
    EpochTree::build_parallel(key, label, strategy).roots()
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
        sake::Identity::new(name).with::<Blake3>(signer, Authentication::<Records>::default());
    let transport = SakeSips::new(sake::Sake::new(
        identity,
        synchrony_bound,
        max_handshake_age,
        strategy,
    ));
    let entry = transport.sips::<Identity, Blake3>(0);
    (transport, entry)
}

/// A finite, externally provisioned voting schedule for a fixed committee.
/// Clones share one signing counter per epoch.
#[derive(Clone)]
pub struct WotsCPreset<N: PublicKey = Identity> {
    name: N,
    schemes: Arc<[Scheme<N>]>,
    commitments: Arc<[EpochCommitment<blake3::Digest>]>,
}

impl<N: PublicKey> WotsCPreset<N> {
    /// Binds the local seed to the authenticated schedule. A node outside
    /// the committee can verify the schedule without a signing seed.
    pub fn new(
        name: N,
        seed: Option<&Secret<[u8; 32]>>,
        committees: Vec<Committee<N>>,
    ) -> Result<Self, EvmError> {
        let members = committees
            .first()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| EvmError::Config("empty WOTS+C schedule".into()))?
            .keys()
            .clone();
        let mut labels = BTreeSet::new();
        let mut schemes = Vec::with_capacity(committees.len());
        let mut commitments = Vec::with_capacity(committees.len());

        // Never bind the same signing tree to two identities or epochs.
        for (index, committee) in committees.into_iter().enumerate() {
            if committee.keys() != &members
                || !committee.values().iter().all(|r| labels.insert(r.label))
            {
                return Err(EvmError::Config(
                    "inconsistent WOTS+C committee or reused voting tree".into(),
                ));
            }
            let scheme = if let Some(roots) = committee.get_value(&name) {
                let seed =
                    seed.ok_or_else(|| EvmError::Config("missing local vote seed".into()))?;
                let (key, label) = derive(seed, &name, Epoch::new(index as u64));
                if roots.label != label {
                    return Err(EvmError::Config("vote seed does not match epoch".into()));
                }
                let tree = EpochTree::from_roots(key, roots.clone())
                    .ok_or_else(|| EvmError::Config("invalid WOTS+C voting roots".into()))?;
                Scheme::signer(NAMESPACE, committee, tree)
                    .ok_or_else(|| EvmError::Config("unregistered voting tree".into()))?
            } else {
                Scheme::verifier(NAMESPACE, committee)
            };
            let tree = scheme
                .epoch_super_tree(&Sequential)
                .ok_or_else(|| EvmError::Config("invalid WOTS+C committee".into()))?;
            commitments.push(tree.commitment());
            schemes.push(scheme);
        }
        Ok(Self {
            name,
            schemes: schemes.into(),
            commitments: commitments.into(),
        })
    }
}

impl<N: PublicKey> SchemeBuilder for WotsCPreset<N> {
    type Name = N;
    type Scheme = Scheme<N>;

    fn name(&self) -> N {
        self.name.clone()
    }

    fn build(&self, epoch: Epoch, participants: Set<N>) -> Result<Scheme<N>, EvmError> {
        let scheme = usize::try_from(epoch.get())
            .ok()
            .and_then(|i| self.schemes.get(i))
            .ok_or_else(|| EvmError::Config(format!("no voting tree for epoch {epoch}")))?;
        if scheme.participants() != &participants {
            return Err(EvmError::Config(format!(
                "unexpected committee for epoch {epoch}"
            )));
        }
        Ok(scheme.clone())
    }

    fn voting_commitments(
        &self,
        blocks_per_epoch: u64,
    ) -> Result<Arc<[EpochCommitment<blake3::Digest>]>, EvmError> {
        if !(2..=EPOCH_LENGTH).contains(&blocks_per_epoch) {
            return Err(EvmError::Config(format!(
                "WOTS+C epochs require 2 to {EPOCH_LENGTH} blocks"
            )));
        }
        Ok(self.commitments.clone())
    }
}

//! Committee material every node derives from the participant list.

use crate::config::RunConfig;
use commonware_consensus::{
    multimmit::{
        config::{Parameters, Protocol, Tuning},
        scheme::{Generic, fn_dsa},
        types::{BlockRef, CertificateId, ChainId, CodecConfig, EpochGenesis, PathLimits},
    },
    types::{Epoch, Height, Participant, ViewDelta},
};
use commonware_cryptography::{Hasher as _, Sha256, Signer as _, ed25519, sha256::Digest};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_math::algebra::Random as _;
use commonware_utils::{TestRng, TryFromIterator as _, ordered::BiMap};
use std::{sync::Arc, time::Duration};

/// Whether chains with zero pipeline depth and extension bound are payment chains.
pub const PAYMENTS: bool = cfg!(feature = "payments");

/// Each network identity registers a separate FN-DSA-512 key for consensus.
pub type Suite = fn_dsa::Scheme<ed25519::PublicKey, FnDsa512>;

/// Signature namespace for this example's consensus deployment.
const CONSENSUS_NAMESPACE: &[u8] = b"_COMMONWARE_MULTILOG_CONSENSUS";

/// Seed every node uses to derive the same committee material.
const COMMITTEE_SEED: u64 = 42;

/// Views kept below the current view.
///
/// The committee is fixed and the engine runs indefinitely, so this window is what bounds memory.
const VIEW_RETENTION: u64 = 64;

/// Default time to wait for a proposal before taking the timeout path.
const VIEW_TIMEOUT: Duration = Duration::from_secs(2);

/// How long consensus waits before retrying a declined proposal request.
const PRODUCTION_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// The committee every node derives from one shared seed.
///
/// Every node knows every key, so this committee suits only an example. A real deployment gives
/// each validator its own keys from a key ceremony.
pub struct Committee {
    /// The validated immutable epoch configuration.
    pub config: Protocol<Digest>,
    /// Network identities in participant order.
    pub identities: Vec<ed25519::PublicKey>,
    /// Network private keys in participant order.
    pub network_keys: Vec<ed25519::PrivateKey>,
    /// One signing scheme per participant, in participant order.
    pub signers: Vec<Generic<Suite>>,
    /// A keyless verification scheme.
    pub verifier: Generic<Suite>,
}

impl Committee {
    /// Derives the committee from `seed` with one chain per producer. With [`PAYMENTS`] enabled,
    /// zero proposal depth and zero extension bound make those chains payment chains.
    fn new(seed: u64, participants: u32, producers: Vec<Participant>, limits: PathLimits) -> Self {
        let mut network_keys = (0..participants)
            .map(|index| ed25519::PrivateKey::from_seed(seed ^ (u64::from(index) + 1)))
            .collect::<Vec<_>>();
        network_keys.sort_by_key(|key| key.public_key());
        let identities = network_keys
            .iter()
            .map(|key| key.public_key())
            .collect::<Vec<_>>();
        let chains = u32::try_from(producers.len()).expect("producer count must fit in a u32");
        let genesis = genesis(seed, chains);
        let parameters = Parameters::new(
            genesis.epoch(),
            CONSENSUS_NAMESPACE,
            participants as usize,
            producers,
            limits,
        )
        .expect("validated committee configuration must form valid parameters")
        .with_payments(PAYMENTS)
        .expect("the epoch has no closing view");
        let config = Protocol::from_parameters(Arc::new(parameters), genesis)
            .expect("validated committee configuration must form a valid protocol");

        // Derive the signing keys in the same identity order on every node.
        let mut rng = TestRng::new(seed);
        let signing_keys = (0..participants)
            .map(|_| PrivateKey::<FnDsa512>::random(&mut rng))
            .collect::<Vec<_>>();
        let roster = BiMap::try_from_iter(
            identities
                .iter()
                .cloned()
                .zip(signing_keys.iter().map(|key| key.public_key())),
        )
        .expect("committee keys must be unique");
        let signers = signing_keys
            .into_iter()
            .map(|key| {
                Suite::signer(config.parameters(), roster.clone(), key)
                    .expect("each signing key must belong to the committee")
            })
            .collect();
        let verifier = Suite::verifier(config.parameters(), roster)
            .expect("the roster must match the epoch configuration");
        Self {
            config,
            identities,
            network_keys,
            signers,
            verifier,
        }
    }

    /// Returns the bounded codec configuration of the epoch.
    pub const fn codec(&self) -> CodecConfig {
        self.config.codec_config()
    }
}

/// Returns the synthetic genesis facts every node derives from `seed`, one tip per chain.
fn genesis(seed: u64, chains: u32) -> EpochGenesis<Digest> {
    let digest = |label: &[u8], marker: u64| {
        Sha256::hash(&[
            CONSENSUS_NAMESPACE,
            label,
            &seed.to_be_bytes(),
            &marker.to_be_bytes(),
        ])
    };
    let tips = (0..chains)
        .map(|chain| {
            BlockRef::new(
                ChainId::new(chain),
                Height::zero(),
                digest(b"tip", u64::from(chain)),
            )
        })
        .collect();
    EpochGenesis::new(
        Epoch::zero(),
        digest(b"leader", 0),
        CertificateId::new(digest(b"vqc", 0)),
        CertificateId::new(digest(b"lqc", 0)),
        tips,
    )
    .expect("genesis must name one tip per chain")
}

/// Returns each producer's committee position, in chain order.
///
/// Every producer must be a participant.
fn producer_participants(participants: &[u64], producers: &[u64]) -> Vec<Participant> {
    producers
        .iter()
        .map(|producer| {
            let index = participants
                .iter()
                .position(|participant| participant == producer)
                .expect("every producer must be a participant");
            Participant::from_usize(index)
        })
        .collect()
}

/// Derives the committee every node shares from a validated configuration.
pub fn derive(config: &RunConfig) -> Committee {
    let seed = config
        .benchmark
        .as_ref()
        .map_or(COMMITTEE_SEED, |benchmark| benchmark.committee_seed);
    let participants = &config.network.participants;
    Committee::new(
        seed,
        u32::try_from(participants.len()).expect("participant count must fit in a u32"),
        producer_participants(participants, &config.network.producers),
        config
            .tuning
            .limits()
            .expect("pipeline limits must have passed validation"),
    )
}

/// Returns the tuning every node in the committee shares.
///
/// The artifact byte limit is left to the engine, because the largest artifact grows with
/// participants, chains, pipeline depth, and extension bound together. The engine uses the
/// committee's largest artifact size, with a floor of 1 MiB.
pub const fn tuning() -> Tuning {
    Tuning {
        production_interval: PRODUCTION_RETRY_INTERVAL,
        view_retention: ViewDelta::new(VIEW_RETENTION),
        ..Tuning::new(VIEW_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EXTENSION_BOUND, PIPELINE_DEPTH};
    use commonware_consensus::{Epochable as _, multimmit::types::TransactionBlockHeader};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    #[test]
    fn tuning_is_valid_for_the_shipped_committee() {
        // The engine cross-checks the tuning against the committee, so an over-tight bound only
        // shows up at startup. Check it here so the example cannot ship a manifest it rejects,
        // for the default pipelined chains and for certified-only chains with a widened window.
        let certified = PathLimits::new(0, 0).with_pipeline_window(16).unwrap();
        for participants in [6u32, 7, 11, 50] {
            for limits in [PathLimits::new(PIPELINE_DEPTH, EXTENSION_BOUND), certified] {
                let committee = Committee::new(
                    COMMITTEE_SEED,
                    participants,
                    vec![Participant::new(1), Participant::new(participants - 1)],
                    limits,
                );
                assert!(
                    tuning()
                        .validate::<Sha256, Suite>(&committee.config)
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn nodes_derive_the_same_committee() {
        // Two nodes derive the same committee from the same seed.
        let limits = PathLimits::new(PIPELINE_DEPTH, EXTENSION_BOUND);
        let producers = vec![Participant::new(0), Participant::new(3)];
        let first = Committee::new(COMMITTEE_SEED, 7, producers.clone(), limits);
        let second = Committee::new(COMMITTEE_SEED, 7, producers, limits);

        // A DA certificate needs n - 2f shares, here 5 of 7, with or without payment chains.
        assert_eq!(first.codec().da_quorum(), 5);
        assert_eq!(first.identities, second.identities);
        assert_eq!(first.config.genesis().tips().len(), 2);
        for (index, signer) in first.signers.iter().enumerate() {
            assert_eq!(signer.me(), Some(Participant::from_usize(index)));
        }

        // Shares one node derived combine under the verifier another node derived.
        let header = TransactionBlockHeader::new(
            first.config.epoch(),
            ChainId::new(0),
            Height::new(1),
            first.config.genesis().tips()[0].digest(),
            Sha256::hash(&[b"body"]),
        )
        .expect("header must be valid");
        let votes = first.signers[..first.codec().da_quorum()]
            .iter()
            .map(|signer| {
                signer
                    .sign_da_vote(header.clone())
                    .expect("signer must hold a share")
            })
            .collect::<Vec<_>>();
        assert!(
            second
                .verifier
                .assemble_da_certificate(&mut test_rng(), &votes, &Sequential)
                .is_ok()
        );
    }

    #[test]
    fn producer_keys_define_chain_order() {
        assert_eq!(
            producer_participants(&[10, 20, 30, 40], &[40, 20]),
            [Participant::new(3), Participant::new(1)]
        );
        assert_eq!(
            producer_participants(&[10, 20], &[10, 20]),
            [Participant::new(0), Participant::new(1)]
        );
    }
}

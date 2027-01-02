//! A running validator changes its voting credentials without changing its routing name.

#![recursion_limit = "256"]

#[path = "validator_upgrades/signing.rs"]
mod signing;
#[path = "support/wallet.rs"]
mod wallet;

use alloy_consensus::TxEip1559;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _};
use commonware_consensus::{
    simplex::{
        scheme::Namespace,
        types::{Certificate, Subject, Vote},
    },
    types::Epoch,
};
use commonware_cryptography::{
    Digestible as _, Signer,
    certificate::{Provider as _, Roster as _, ScopeCfg, UnboundedCodec, Verifier},
    keccak256::Digest,
};
use commonware_cryptography_fn_dsa::{self as falcon, FnDsa512};
use commonware_cryptography_ml_dsa::{self as lattice, MlDsa65};
use commonware_evm::{
    ChannelSink, EvmBlock, EvmConfig, EvmError, EvmNode, Fork, Forks, GenesisAccount,
    OrchestratorConfig, OutboxEvent, SchemeBuilder, ValidatorNetwork, channels,
    consensus::{Committee, start_validator},
    max_p2p_message_size,
    rules::{
        AdminValidatorPolicy, CwEvmTypes, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, IValidatorManager,
        PolicyError, StakingPolicy, StateSnapshot, VALIDATOR_PRECOMPILE_ADDRESS, ValidatorPeer,
    },
    types::{CONSENSUS_NAMESPACE, block::Whole},
};
use commonware_evm_rules::aa::wots::wallet::Wallet;
use commonware_p2p::{
    simulated::{Config, Link, Network, SplitTarget},
    utils::mux,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Quota, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_utils::{
    N3f1, NZU16, NZU32, NZUsize,
    ordered::{BiMap, Map},
    probability,
    sync::Mutex,
    test_rng,
};
use evm2::precompiles::Precompile;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

type Name = falcon::PublicKey<FnDsa512>;
const LENGTH: u64 = 4;
const SWITCH: u64 = 2;

commonware_cryptography::impl_certificate_individual!(
    "Validator", Subject<'a, D>, Namespace, N3f1, K, K: Signer
);

#[derive(Clone)]
struct Keys<K> {
    name: Name,
    local: [K; 2],
}

impl<K: Signer> SchemeBuilder for Keys<K> {
    type Name = Name;
    type Scheme = Scheme<Name, K>;

    fn name(&self) -> Name {
        self.name.clone()
    }

    fn build(&self, committee: &Committee<Name>) -> Result<Self::Scheme, EvmError> {
        // Index the local key by its own name, even if someone else's seat
        // has a key that this process also knows.
        let keys = committee.members.try_map_values(|_, bytes| {
            let bytes = bytes
                .as_ref()
                .ok_or_else(|| EvmError::Config("missing vote key".into()))?;
            K::PublicKey::decode(Copying(bytes))
                .map_err(|_| EvmError::Config("bad vote key".into()))
        })?;
        let local = self
            .local
            .iter()
            .find(|key| keys.get_value(&self.name) == Some(&key.public_key()))
            .expect("missing local signing key");
        let roster = BiMap::try_from(keys).unwrap();
        Ok(Scheme::signer(CONSENSUS_NAMESPACE, roster, local.clone()).unwrap())
    }
}

fn exercise<K: Signer>(admin_seed: u8, keys: impl Fn(u64) -> [K; 2]) {
    let validators = [1, 2, 3, 4].map(|i| Keys {
        name: falcon::PrivateKey::<FnDsa512>::from_seed(i).public_key(),
        local: keys(i),
    });
    let rosters = [0, 1].map(|i| {
        Map::try_from(
            validators
                .each_ref()
                .map(|v| (v.name.clone(), v.local[i].public_key())),
        )
        .unwrap()
    });
    // The canonical map encodes ordered names, then their corresponding keys.
    let consensus_ids = rosters.each_ref().map(|keys| {
        let mut input = b"_COMMONWARE_EVM_TEST_VOTING_ROSTER_V1".to_vec();
        input.extend_from_slice(&keys.encode());
        keccak256(input)
    });
    assert_ne!(consensus_ids[0], consensus_ids[1]);
    let public = rosters
        .each_ref()
        .map(|keys| keys.map_values(|_, key| Bytes::from(key.encode())));
    let expected = rosters.map(|keys| {
        Scheme::<Name, K>::verifier(CONSENSUS_NAMESPACE, BiMap::try_from(keys).unwrap())
    });
    run(admin_seed, validators, public, consensus_ids, expected);
}

#[test]
fn validators_switch_from_ml_dsa_65_to_fn_dsa_512_while_finalizing() {
    exercise(0xe6, |i| {
        [
            signing::Private::Ml(lattice::PrivateKey::<MlDsa65>::from_seed(10 + i)),
            signing::Private::Fn(falcon::PrivateKey::<FnDsa512>::from_seed(20 + i)),
        ]
    });
}

#[test]
fn validators_rotate_fn_dsa_512_keys_while_finalizing() {
    exercise(0xe7, |i| {
        [10, 20].map(|base| falcon::PrivateKey::<FnDsa512>::from_seed(base + i))
    });
}

// The registry selects a revision. The host supplies the corresponding public
// voting keys at the same stable names in both revisions.
#[derive(Clone)]
struct Policy {
    registry: AdminValidatorPolicy<Name>,
    revision: B256,
    keys: [Map<Name, Bytes>; 2],
}

impl StakingPolicy<Name> for Policy {
    type Peer = Bytes;

    fn precompiles(&self) -> Vec<Precompile<CwEvmTypes>> {
        self.registry.precompiles()
    }

    fn system_accounts(&self) -> Vec<Address> {
        self.registry.system_accounts()
    }

    fn genesis_storage(&self) -> Result<Vec<(Address, U256, U256)>, PolicyError> {
        self.registry.genesis_storage()
    }

    async fn activation(
        &self,
        epoch: u64,
        state: &impl StateSnapshot,
    ) -> Result<Option<(u64, B256)>, PolicyError> {
        self.registry.activation(epoch, state).await
    }

    async fn validators<R: StateSnapshot>(
        &self,
        epoch: u64,
        state: &R,
    ) -> Result<Map<Name, Bytes>, PolicyError> {
        let members = self.registry.validators(epoch, state).await?;
        let keys = match self.activation(epoch, state).await? {
            None => &self.keys[0],
            Some((_, id)) if id == self.revision => &self.keys[1],
            _ => {
                return Err(PolicyError::InvalidCommittee(
                    "unknown signing revision".into(),
                ));
            }
        };
        members.try_map_values(|name, _| {
            keys.get_value(name)
                .cloned()
                .ok_or_else(|| PolicyError::InvalidCommittee("missing voting key".into()))
        })
    }

    fn voting_key(key: &Bytes) -> Option<Bytes> {
        Some(key.clone())
    }
}

fn schedule(admin: &Wallet, revision: B256) -> Bytes {
    let tx = TxEip1559 {
        chain_id: DEFAULT_CHAIN_ID,
        max_fee_per_gas: 2 * u128::from(DEFAULT_BASE_FEE),
        gas_limit: 1_500_000,
        to: TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS),
        input: IValidatorManager::scheduleUpgradeCall {
            epoch: SWITCH,
            rules: revision,
        }
        .abi_encode()
        .into(),
        ..Default::default()
    };
    wallet::payment(admin, tx).encode_2718()
}

fn run<SB>(
    admin_seed: u8,
    validators: [SB; 4],
    keys: [Map<Name, Bytes>; 2],
    consensus_ids: [B256; 2],
    expected: [SB::Scheme; 2],
) where
    SB: SchemeBuilder<Name = Name>,
    SB::Scheme: UnboundedCodec,
    <SB::Scheme as Verifier>::Certificate: commonware_codec::Read<Cfg: ScopeCfg<Epoch>>,
{
    let config = deterministic::Config::default()
        .with_seed(97)
        .with_timeout(Some(Duration::from_secs(30)));
    deterministic::Runner::new(config).start(|context| async move {
        // Install the next rules without scheduling them locally.
        let initial = Fork {
            blocks_per_epoch: LENGTH,
            term_length: 1,
            consensus_id: consensus_ids[0],
            ..Default::default()
        };
        let mut forks = Forks::new(initial).unwrap();
        let revision = forks
            .install(Fork {
                consensus_id: consensus_ids[1],
                ..initial
            })
            .unwrap();
        let admin = wallet::wallet(admin_seed);
        let address = admin.address();
        let names = keys[0].keys().clone();
        assert_eq!(&names, keys[1].keys());
        let peers = keys[0].map_values(|name, _| {
            let port = 4100 + names.position(name).unwrap() as u16;
            ValidatorPeer::symmetric(name.clone(), ([127, 0, 0, 1], port).into())
        });
        let policy = Policy {
            registry: AdminValidatorPolicy::new(address, peers),
            revision,
            keys,
        };
        let activation = schedule(&admin, revision);

        // Give the four validators reliable bidirectional links.
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            Config {
                max_size: max_p2p_message_size::<SB>(4, forks.limits()).unwrap(),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(4),
                max_peers_per_set: NZUsize!(4),
            },
            names.iter().cloned(),
        )
        .await;
        network.start();
        for a in &names {
            for b in names.iter().filter(|b| *b != a) {
                oracle
                    .add_link(
                        a.clone(),
                        b.clone(),
                        Link {
                            latency: Duration::from_millis(5),
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }
        }

        // Record actual packets without interfering with the engine's receiver.
        let traffic = Arc::new(Mutex::new(Vec::new()));
        let mut nodes = Vec::new();
        for (i, builder) in validators.into_iter().enumerate() {
            let ctx = context.child("validator").with_attribute("index", i);
            let ctrl = oracle.control(builder.name());
            let register = async |channel| {
                let (sender, receiver) = ctrl
                    .register(channel, Quota::per_second(NZU32!(10_000)))
                    .await
                    .unwrap();
                if !matches!(
                    channel,
                    channels::VOTES | channels::CERTIFICATES | channels::BROADCAST
                ) {
                    return (sender, receiver);
                }
                let traffic = traffic.clone();
                let (receiver, _) =
                    receiver.split_with(ctx.child("observe"), move |(from, msg)| {
                        traffic.lock().push((channel, from.clone(), msg.clone()));
                        SplitTarget::Primary
                    });
                (sender, receiver)
            };
            let network = ValidatorNetwork {
                votes: register(channels::VOTES).await,
                certificates: register(channels::CERTIFICATES).await,
                resolver: register(channels::RESOLVER).await,
                backfill: register(channels::BACKFILL).await,
                broadcast: register(channels::BROADCAST).await,
                qmdb_sync: register(channels::QMDB_SYNC).await,
                probe: register(channels::PROBE).await,
                peer_provider: oracle.manager(),
                blocker: ctrl,
                on_peers: None,
            };
            let config = EvmConfig {
                forks: forks.clone(),
                partition_prefix: format!("validator-{i}"),
                empty_block_wait: Duration::from_millis(100),
                genesis_alloc: BTreeMap::from([(
                    address,
                    GenesisAccount {
                        balance: U256::from(10_000_000_000_000_000_000u128),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            };
            let cache = CacheRef::new(NZU16!(4096), NZUsize!(128));
            let (sink, output) = ChannelSink::new();
            let built =
                EvmNode::builder(config.clone(), builder.clone(), policy.clone(), Sequential)
                    .with_sink(sink)
                    .build_components(&ctx, cache.clone())
                    .await
                    .unwrap();
            let provider = built.provider.clone();
            let (node, task) = Box::pin(start_validator(
                ctx,
                &config,
                &builder,
                built,
                cache,
                network,
                OrchestratorConfig::default(),
                Sequential,
            ))
            .await
            .unwrap();
            nodes.push((node, task, output, provider));
        }

        // Finalize under the original keys, then submit the same admin call to
        // each mempool. Epoch one must still use the original keys.
        let mut hashes = BTreeMap::new();
        let mut scheduled = false;
        for height in 1..=SWITCH * LENGTH + 2 {
            for (_, _, output, _) in &mut nodes {
                let OutboxEvent::Block(block) = output.recv().await.unwrap() else {
                    panic!("missing finalized block {height}");
                };
                assert_eq!(block.number(), height);
                assert_eq!(block.epoch, height / LENGTH);
                if height == 1 {
                    let registry = block
                        .diff
                        .accounts
                        .iter()
                        .find(|a| a.address == VALIDATOR_PRECOMPILE_ADDRESS)
                        .expect("validator registry in genesis allocation");
                    assert!(registry.exists && registry.nonce >= 1);
                }
                assert_eq!(
                    block.next_fork,
                    if height + 1 < SWITCH * LENGTH {
                        initial.id()
                    } else {
                        revision
                    }
                );
                assert_eq!(*hashes.entry(height).or_insert(block.hash), block.hash);
                if height > 1 {
                    assert_eq!(block.header.parent_hash, hashes[&(height - 1)]);
                }
                if !block.transactions.is_empty() {
                    assert_eq!(block.transactions, [activation.clone()]);
                    assert!(block.receipts[0].status);
                    assert!(block.epoch < SWITCH);
                    scheduled = true;
                }
            }
            if height == 1 {
                for (node, _, _, _) in &nodes {
                    node.submit_raw_tx(activation.clone()).await.unwrap();
                }
            }
        }
        assert!(scheduled);

        // Match finalizations to their broadcast blocks and all four outboxes.
        let mut blocks = BTreeMap::new();
        let mut votes = BTreeMap::new();
        let mut proofs = BTreeMap::new();
        for (channel, sender, packet) in std::mem::take(&mut *traffic.lock()) {
            if channel == channels::BROADCAST {
                let block = EvmBlock::<Name, Whole>::decode_cfg(packet, &forks.limits()).unwrap();
                blocks.insert(block.digest(), (block.number(), block.eth_hash()));
                continue;
            }
            let (epoch, bytes) = mux::parse(packet).unwrap();
            if channel == channels::VOTES {
                if let Vote::Finalize(vote) = Vote::<SB::Scheme, Digest>::decode(bytes).unwrap() {
                    assert_eq!(vote.round().epoch().get(), epoch);
                    assert_eq!(&sender, names.get(vote.attestation.signer.into()).unwrap());
                    votes.entry((epoch, sender)).or_insert(vote);
                }
            } else {
                let cfg = expected[usize::from(epoch >= SWITCH)].certificate_codec_config();
                if let Certificate::Finalization(proof) =
                    Certificate::<SB::Scheme, Digest>::decode_cfg(bytes, &cfg).unwrap()
                {
                    assert_eq!(proof.round().epoch().get(), epoch);
                    proofs.entry(epoch).or_insert(proof);
                }
            }
        }

        // Verify each retained epoch after the switch. Holding the signed
        // proposal fixed isolates the effect of changing the verifier's keys.
        let mut rng = test_rng();
        for epoch in 0..=SWITCH {
            let index = usize::from(epoch >= SWITCH);
            let proof = &proofs[&epoch];
            let (height, hash) = blocks[&proof.proposal.payload];
            assert_eq!(height / LENGTH, epoch);
            assert_eq!(hashes[&height], hash);
            assert!(proof.verify(&mut rng, &expected[index], &Sequential));
            assert!(!proof.verify(&mut rng, &expected[1 - index], &Sequential));

            // Matching the algorithm and key is insufficient if the payload changes.
            let mut altered = proof.clone();
            altered.proposal.payload.0[0] ^= 1;
            assert!(!altered.verify(&mut rng, &expected[index], &Sequential));

            // A quorum can advance while one node still votes with a stale key.
            for name in &names {
                let vote = &votes[&(epoch, name.clone())];
                assert!(vote.verify(&mut rng, &expected[index], &Sequential));
                assert!(!vote.verify(&mut rng, &expected[1 - index], &Sequential));
            }

            // Inspect the providers the running engines actually updated.
            for (_, _, _, provider) in &nodes {
                let live = provider
                    .verifier(Epoch::new(epoch))
                    .expect("retained verifier");
                assert_eq!(live.participants(), &names);
                assert!(proof.verify(&mut rng, &*live, &Sequential));
                let other = provider
                    .verifier(Epoch::new(if index == 0 { SWITCH } else { SWITCH - 1 }))
                    .unwrap();
                assert!(!proof.verify(&mut rng, &*other, &Sequential));
            }
        }
    });
}

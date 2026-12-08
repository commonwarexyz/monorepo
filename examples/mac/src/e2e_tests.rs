//! End-to-end execution tests over full validators (Simplex + marshal Inline + Executor +
//! ordered::Stateful + QMDB + Checker + real SAKE/CUPS session servers and clients).

#![allow(clippy::large_futures)]

use crate::{
    application::TagChecker,
    checker::{CheckEntry, Stopped},
    pool::InsertResult,
    publish::{
        BlockStream, SignedBlock, Store as _, StreamConfig, decode_key, encode_key,
        memory::MemoryStore,
    },
    session::client::{
        Client, ClientError, Config as ClientConfig, Runner as ClientRunner,
        Validator as ClientValidator,
    },
    tag::{Binding, LOG2_TRANSACTIONS, SECURITY_BITS, Tag, Tags, tag_bits},
    types::{Account, AccountState, Executed, Outcome, Submission, Transaction, ValidatorKey},
    validator::{
        Channels, Config as ValidatorConfig, DEFAULT_MAX_PENDING_ACKS, RECOMMENDED_STACK_SIZE,
        Validator, max_p2p_message_size, start as start_validator, start_with_checker,
    },
};
use bytes::Bytes;
use commonware_codec::Decode as _;
use commonware_consensus::types::{Epoch, EpochDelta, Height, View};
use commonware_cryptography::{
    Digestible as _, Signer as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    sha256::Digest as Sha256Digest,
};
use commonware_glue::executor;
use commonware_macros::select;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network, Oracle};
use commonware_runtime::{
    Clock as _, Handle, Quota, Runner as _, Spawner as _, Supervisor as _, deterministic,
};
use commonware_utils::{NZU32, NZU64, NZUsize, Participant, ordered::Set, probability, test_rng};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    time::Duration,
};

const TAG_BITS: u32 = 64;
const MAX_TXS: usize = 16;

fn run_with_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(RECOMMENDED_STACK_SIZE)
        .spawn(f)
        .expect("spawn e2e test thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[derive(Clone, Copy)]
struct FixedChecker(bool);

impl TagChecker for FixedChecker {
    fn check_block(
        &self,
        _proposer: Participant,
        entries: Vec<CheckEntry>,
    ) -> impl Future<Output = Result<Vec<bool>, Stopped>> + Send {
        let verdict = self.0;
        let len = entries.len();
        async move { Ok(vec![verdict; len]) }
    }
}

struct CommitteeKeys {
    signers: Vec<MlDsaPrivateKey<MlDsa65>>,
    participants: Set<ValidatorKey>,
}

impl CommitteeKeys {
    fn generate(n: usize, seed_rng: &mut impl rand_core::CryptoRng) -> Self {
        let mut pairs: Vec<(ValidatorKey, MlDsaPrivateKey<MlDsa65>)> = Vec::with_capacity(n);
        for _ in 0..n {
            let sk = MlDsaPrivateKey::<MlDsa65>::random(&mut *seed_rng);
            pairs.push((sk.public_key(), sk));
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let pks: Vec<ValidatorKey> = pairs.iter().map(|(pk, _)| pk.clone()).collect();
        let signers: Vec<MlDsaPrivateKey<MlDsa65>> = pairs.into_iter().map(|(_, sk)| sk).collect();
        let participants: Set<ValidatorKey> = pks.try_into().expect("unique validator keys");
        Self {
            signers,
            participants,
        }
    }
}

async fn setup_p2p(
    context: &deterministic::Context,
    participants: &Set<ValidatorKey>,
    slow_peer: Option<usize>,
    tag_bits: u32,
) -> (Handle<()>, Oracle<ValidatorKey, deterministic::Context>) {
    let n = participants.len() as u32;
    let max_size = max_p2p_message_size(n, MAX_TXS, tag_bits);
    let keys: Vec<ValidatorKey> = participants.iter().cloned().collect();
    let (network, oracle) = Network::new_with_peers(
        context.child("p2p"),
        NetConfig {
            max_size,
            max_peers_per_set: NZUsize!(keys.len()),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        keys.clone(),
    )
    .await;
    let handle = network.start();
    let fast = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    };
    let slow = Link {
        latency: Duration::from_millis(200),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    };
    for (i, a) in keys.iter().enumerate() {
        for (j, b) in keys.iter().enumerate() {
            if i == j {
                continue;
            }
            let link = if slow_peer == Some(i) || slow_peer == Some(j) {
                slow.clone()
            } else {
                fast.clone()
            };
            oracle.add_link(a.clone(), b.clone(), link).await.unwrap();
        }
    }
    (handle, oracle)
}

#[allow(clippy::too_many_arguments)]
async fn spawn_node(
    context: &deterministic::Context,
    oracle: &Oracle<ValidatorKey, deterministic::Context>,
    keys: &CommitteeKeys,
    idx: usize,
    prefix: &str,
    run_tag: &str,
    port: u16,
    binding: Binding,
    tag_bits: u32,
    key_epoch_length: NonZeroU64,
    genesis_balances: &[(Account, u64)],
    fixed_report: Option<bool>,
    store: Option<MemoryStore>,
) -> Validator<deterministic::Context> {
    let me = keys.participants[idx].clone();
    let control = oracle.control(me);
    let quota = Quota::per_second(NZU32!(2048));
    let channels = Channels {
        pending: control.register(0, quota).await.unwrap(),
        recovered: control.register(1, quota).await.unwrap(),
        resolver: control.register(2, quota).await.unwrap(),
        marshal_resolver: control.register(3, quota).await.unwrap(),
        marshal_broadcast: control.register(4, quota).await.unwrap(),
        columns: control.register(5, quota).await.unwrap(),
    };
    let mut cfg = ValidatorConfig::default_with(
        keys.signers[idx].clone(),
        keys.participants.clone(),
        format!("{prefix}-v{idx}"),
        localhost(port),
        binding,
        tag_bits,
        MAX_TXS,
        key_epoch_length,
        genesis_balances.to_vec(),
    );
    if prefix == "e2e1" && idx == 0 {
        cfg.parallel_threads = Some(NZUsize!(2));
    }
    let cfg = cfg.with_store(store);
    let vctx = context
        .child("validator")
        .with_attribute("idx", idx)
        .with_attribute("run", run_tag);
    match fixed_report {
        None => start_validator(vctx, cfg, oracle.manager(), control, channels)
            .await
            .unwrap(),
        Some(verdict) => {
            start_with_checker(vctx, cfg, oracle.manager(), control, channels, move |_| {
                FixedChecker(verdict)
            })
            .await
            .unwrap()
        }
    }
}

fn client_validators(
    keys: &CommitteeKeys,
    nodes: &[Validator<deterministic::Context>],
    override_addrs: &HashMap<usize, SocketAddr>,
) -> Vec<ClientValidator> {
    nodes
        .iter()
        .enumerate()
        .map(|(i, node)| ClientValidator {
            index: Participant::new(i as u32),
            key: keys.participants[i].clone(),
            address: override_addrs.get(&i).copied().unwrap_or(node.session_addr),
        })
        .collect()
}

fn spawn_client(
    context: &deterministic::Context,
    label: &'static str,
    user_sk: MlDsaPrivateKey<MlDsa65>,
    validators: Vec<ClientValidator>,
    binding: Binding,
    tag_bits: u32,
    store: Option<MemoryStore>,
) -> (Client<deterministic::Context>, Handle<()>) {
    let mut cfg = ClientConfig::default_with(user_sk, validators, binding, tag_bits);
    cfg.max_transactions = MAX_TXS;
    cfg.reconnect_initial = Duration::from_millis(20);
    cfg.reconnect_max = Duration::from_millis(100);
    cfg.request_timeout = Duration::from_secs(2);
    let (client, runner) = ClientRunner::with_store(context.child(label), cfg, store);
    let h = runner.start();
    (client, h)
}

async fn wait_block_tx_outcome(
    context: &deterministic::Context,
    chain: &executor::Mailbox<Executed>,
    start_height: u64,
    digest: Sha256Digest,
) -> (u64, Outcome) {
    let mut h = start_height.max(1);
    loop {
        if let Some(blk) = chain.block_at(Height::new(h)).await {
            if let Some(&(_, _, outcome)) = blk
                .inner()
                .settled()
                .expect("store-enabled executed block retains settled")
                .iter()
                .find(|&&(_, d, _)| d == digest)
            {
                return (h, outcome);
            }
            h += 1;
        } else {
            context.sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn wait_stream_tx(
    stream: &mut BlockStream<MemoryStore, deterministic::Context>,
    target: Transaction,
) -> bool {
    loop {
        let blk = stream.next().await.expect("block stream stays open");
        if let Some(&(_, applied)) = blk.transactions.iter().find(|&&(tx, _)| tx == target) {
            return applied;
        }
    }
}

/// Asserts that `tx` confirmed through `BlockStream` rather than the `Request::Account` rule.
///
/// The account rule confirms once `f + 1` validators report an account state with
/// `consumed(tx.nonce)`. Callers that pass `resubmit_timeout >= deadline` stay on the
/// last-attempt path (deferring the single account refresh to
/// `deadline - min(request_timeout, deadline / 2)`), and direct `submit` callers never poll
/// `Request::Account`, so `!client.is_nonce_consumed(tx.nonce)` holds by construction when
/// `BlockStream` confirms `tx`.
fn assert_stream_confirmed(client: &Client<deterministic::Context>, tx: &Transaction) {
    assert!(
        !client.is_nonce_consumed(tx.nonce),
        "expected BlockStream confirmation for nonce {}, but cached account states already confirm it (established_nonce={:?})",
        tx.nonce,
        client.established_nonce(),
    );
}

/// Waits for `client`'s live `BlockStream` to mark `tx` Applied and pins stream confirmation.
async fn wait_client_stream_applied(
    context: &deterministic::Context,
    client: &Client<deterministic::Context>,
    tx: &Transaction,
) {
    let deadline = context.current() + Duration::from_secs(15);
    loop {
        let wait = client.wait_for_state_change();
        if client.is_applied(tx) {
            assert_stream_confirmed(client, tx);
            return;
        }
        select! {
            _ = context.sleep_until(deadline) => {
                panic!("BlockStream did not confirm transaction before deadline");
            },
            _ = wait => {},
        }
    }
}

/// Waits until every validator in `keys` has published through `up_to`, then decodes and
/// verifies every validator's `SignedBlock` for every height `1..=up_to`.
async fn wait_and_verify_store_range(
    context: &deterministic::Context,
    store: &MemoryStore,
    keys: &CommitteeKeys,
    up_to: u64,
) {
    let n = keys.participants.len();
    loop {
        let mut all_ready = true;
        for i in 0..n {
            let p = Participant::new(i as u32);
            let start = Bytes::copy_from_slice(&encode_key(p, Height::new(1)));
            let end = Bytes::copy_from_slice(&encode_key(p, Height::new(u64::MAX)));
            let top = store.last(start, end).await.unwrap();
            let expected_key = encode_key(p, Height::new(up_to));
            if top.is_none_or(|(k, _)| k.as_ref() < expected_key.as_slice()) {
                all_ready = false;
                break;
            }
        }
        if all_ready {
            break;
        }
        context.sleep(Duration::from_millis(25)).await;
    }

    for i in 0..n {
        let p = Participant::new(i as u32);
        for h in 1..=up_to {
            let raw_key = encode_key(p, Height::new(h));
            let val = store
                .get(&raw_key)
                .unwrap_or_else(|| panic!("validator {i} missing stored record at height {h}"));
            let signed = SignedBlock::decode_cfg(val, &MAX_TXS).unwrap_or_else(|err| {
                panic!("validator {i} height {h} failed SignedBlock decode: {err}")
            });
            assert_eq!(
                signed.block.height,
                Height::new(h),
                "validator {i} stored record height mismatch at height {h}"
            );
            assert!(
                signed.verify(&keys.participants[i]),
                "validator {i} signature failed verification at height {h}"
            );
        }
    }
}

async fn wait_executed_height(
    context: &deterministic::Context,
    nodes: &[&Validator<deterministic::Context>],
    height: u64,
) {
    let h = Height::new(height);
    loop {
        let mut all_ready = true;
        for node in nodes {
            if node.chain.block_at(h).await.is_none() {
                all_ready = false;
                break;
            }
        }
        if all_ready {
            return;
        }
        context.sleep(Duration::from_millis(20)).await;
    }
}

async fn highest_common_height(nodes: &[&Validator<deterministic::Context>]) -> u64 {
    let mut h = 0u64;
    loop {
        let next = Height::new(h + 1);
        let mut all = true;
        for node in nodes {
            if node.chain.block_at(next).await.is_none() {
                all = false;
                break;
            }
        }
        if !all {
            return h;
        }
        h += 1;
    }
}

/// Asserts Consistency (equal executed chain digests and account states across all honest
/// validators) and Input Authenticity (no honest account ever gets status yes on an unsubmitted
/// digest).
async fn assert_honest_convergence(
    nodes: &[&Validator<deterministic::Context>],
    up_to: u64,
    expected_accounts: &[(Account, AccountState)],
    allowed_honest: &HashMap<Account, HashSet<Sha256Digest>>,
) {
    for h in 1..=up_to {
        let hh = Height::new(h);
        let base = nodes[0]
            .chain
            .block_at(hh)
            .await
            .expect("base honest validator has executed block");
        for node in &nodes[1..] {
            let got = node
                .chain
                .block_at(hh)
                .await
                .expect("peer honest validator has executed block");
            assert_eq!(
                got.digest(),
                base.digest(),
                "executed digest diverged at height {h}"
            );
            assert_eq!(
                got.inner(),
                base.inner(),
                "executed block diverged at height {h}"
            );
        }
        for &(account, digest, outcome) in base
            .inner()
            .settled()
            .expect("store-enabled executed block retains settled")
        {
            if outcome != Outcome::Rejected
                && let Some(allowed) = allowed_honest.get(&account)
            {
                assert!(
                    allowed.contains(&digest),
                    "input authenticity violated at height {h}: unexpected non-rejected tx"
                );
            }
        }
    }
    for node in nodes {
        for &(account, expected) in expected_accounts {
            let got = node.databases.read_account(account).await;
            assert_eq!(
                got, expected,
                "account state mismatch across honest validators"
            );
        }
    }
}

// Pins Consistency, Liveness, and Input Authenticity across an honest run with multiple
// proposers, a user holding keys from exactly 4f + 1 validators, and transfer rules (overdraw,
// nonce reuse, dependent transfers, and credits spendable in the next block).
#[test]
fn e2e_honest_4f1_and_transfers() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let carol_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let carol = Account::from_public_key(&carol_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 100)];

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            // Keep deterministic runtime ticking while validator 0's Rayon pool runs async tasks.
            let _rayon_tick = context.child("rayon_tick").spawn(|c| async move {
                loop {
                    std::thread::yield_now();
                    c.sleep(Duration::from_millis(1)).await;
                }
            });
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e1",
                        "r1",
                        20_000 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();

            // Alice and Carol connect to all 6 validators. Bob connects only to 4f + 1 = 5 (v5
            // unreachable).
            let all_vals = client_validators(&keys, &nodes, &HashMap::new());
            let mut bob_overrides = HashMap::new();
            bob_overrides.insert(5, localhost(29_999));
            let bob_vals = client_validators(&keys, &nodes, &bob_overrides);

            let (alice_c, _ah) = spawn_client(
                &context,
                "alice",
                alice_sk,
                all_vals.clone(),
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            let (bob_c, _bh) = spawn_client(
                &context,
                "bob",
                bob_sk,
                bob_vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            let (carol_c, _ch) = spawn_client(
                &context,
                "carol",
                carol_sk,
                all_vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );

            while alice_c.connected_count() < 6
                || alice_c.choose_epoch() != Some(Epoch::zero())
                || bob_c.choose_epoch() != Some(Epoch::zero())
                || carol_c.choose_epoch() != Some(Epoch::zero())
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> = HashMap::from([
                (alice, HashSet::new()),
                (bob, HashSet::new()),
                (carol, HashSet::new()),
            ]);
            // Alice submits two transfers directly to distinct proposers (0 and 1) and confirms
            // both over her live BlockStream without Request::Account polling.
            let tx_a0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 120,
            };
            allowed.entry(alice).or_default().insert(tx_a0.digest());
            let sub_a0 = alice_c
                .build_submission(tx_a0, Participant::new(0))
                .unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(0), sub_a0).await.unwrap(),
                Ok(())
            );
            wait_client_stream_applied(&context, &alice_c, &tx_a0).await;

            let tx_a1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 80,
            };
            allowed.entry(alice).or_default().insert(tx_a1.digest());
            let sub_a1 = alice_c
                .build_submission(tx_a1, Participant::new(1))
                .unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(1), sub_a1).await.unwrap(),
                Ok(())
            );
            wait_client_stream_applied(&context, &alice_c, &tx_a1).await;

            // Overdraw (nonce 2, amount 5000) and beyond-window nonce (99 > 2 + 64) stop early
            // with NotConfirmed
            // carrying the Dropped and nonce observations, and nonce reuse (0) is ordered and
            // reported Dropped on the stream.
            let tx_over = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 2,
                to: bob,
                amount: 5000,
            };
            allowed.entry(alice).or_default().insert(tx_over.digest());
            let drop_over = alice_c
                .submit_until_applied(
                    bob,
                    2,
                    5000,
                    Duration::from_secs(3),
                    Duration::from_secs(30),
                )
                .await;
            assert!(matches!(
                drop_over,
                Err(ClientError::NotConfirmed {
                    transaction: t,
                    observed_dropped: true,
                    observed_nonce: Some(2),
                }) if t.digest() == tx_over.digest()
            ));
            assert_eq!(alice_c.query_account().await, Some(2));

            let tx_ahead = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 99,
                to: bob,
                amount: 10,
            };
            allowed.entry(alice).or_default().insert(tx_ahead.digest());
            let ahead_res = alice_c
                .submit_until_applied(bob, 99, 10, Duration::from_secs(3), Duration::from_secs(30))
                .await;
            assert!(matches!(
                ahead_res,
                Err(ClientError::NotConfirmed {
                    transaction: t,
                    observed_dropped: true,
                    observed_nonce: Some(2),
                }) if t.digest() == tx_ahead.digest()
            ));

            let mut reuse_stream = BlockStream::new(
                store.clone(),
                context.child("reuse_stream"),
                keys.participants.clone(),
                MAX_TXS,
                Some(1),
                StreamConfig::default(),
            );
            let tx_reuse = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 10,
            };
            allowed.entry(alice).or_default().insert(tx_reuse.digest());
            let sub_reuse = alice_c
                .build_submission(tx_reuse, Participant::new(0))
                .unwrap();
            assert_eq!(
                alice_c
                    .submit(Participant::new(0), sub_reuse)
                    .await
                    .unwrap(),
                Ok(())
            );
            assert!(!wait_stream_tx(&mut reuse_stream, tx_reuse).await);

            // Alice credits Carol (50), then Carol spends those 50 coins to Bob in the next block.
            let tx_a2 = alice_c
                .submit_until_applied(
                    carol,
                    2,
                    50,
                    Duration::from_secs(12),
                    Duration::from_secs(12),
                )
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx_a2);
            allowed.entry(alice).or_default().insert(tx_a2.digest());
            let tx_c0 = carol_c
                .submit_until_applied(bob, 0, 50, Duration::from_secs(12), Duration::from_secs(12))
                .await
                .unwrap();
            assert_stream_confirmed(&carol_c, &tx_c0);
            allowed.entry(carol).or_default().insert(tx_c0.digest());

            // Bob with keys from exactly 4f + 1 = 5 validators sends 25 to Carol -> Applied.
            assert!(bob_c.key(Participant::new(5), Epoch::zero()).is_none());
            let tx_b0 = bob_c
                .submit_until_applied(
                    carol,
                    0,
                    25,
                    Duration::from_secs(12),
                    Duration::from_secs(12),
                )
                .await
                .unwrap();
            assert_stream_confirmed(&bob_c, &tx_b0);
            allowed.entry(bob).or_default().insert(tx_b0.digest());

            let h = highest_common_height(&refs).await;
            assert!(h >= 4);
            // Wait one more height so all 6 validators have applied the last transfer.
            wait_executed_height(&context, &refs, h + 1).await;

            // Verify the 1-block settlement lag: each ordered tx in block[k].pending settles
            // Applied in block[k + 1].settled.
            let find_ordered_height =
                |dig: Sha256Digest, blocks: &[crate::types::Executed]| -> u64 {
                    blocks
                        .iter()
                        .find(|b| {
                            b.pending()
                                .expect("store-enabled executed block retains pending")
                                .iter()
                                .any(|tx| tx.digest() == dig)
                        })
                        .map(|b| b.height.get())
                        .expect("transaction must appear in some block's pending list")
                };
            let mut chain_blocks = Vec::new();
            for bh in 1..=(h + 1) {
                chain_blocks.push(
                    nodes[0]
                        .chain
                        .block_at(Height::new(bh))
                        .await
                        .unwrap()
                        .inner()
                        .clone(),
                );
            }
            for (acct, dig) in [
                (alice, tx_a0.digest()),
                (alice, tx_a1.digest()),
                (alice, tx_a2.digest()),
                (carol, tx_c0.digest()),
            ] {
                let ord_h = find_ordered_height(dig, &chain_blocks);
                let next_blk = &chain_blocks[ord_h as usize]; // height ord_h + 1 is index ord_h
                assert_eq!(next_blk.height, Height::new(ord_h + 1));
                assert!(
                    next_blk
                        .settled()
                        .expect("store-enabled executed block retains settled")
                        .contains(&(acct, dig, Outcome::Applied)),
                    "tx ordered at height {ord_h} must settle Applied at height {}",
                    ord_h + 1,
                );
            }
            let ord_a0 = find_ordered_height(tx_a0.digest(), &chain_blocks);
            assert_eq!(
                chain_blocks[(ord_a0 - 1) as usize].leader,
                Some(Participant::new(0)),
                "tx_a0 must be ordered by proposer 0"
            );
            let ord_a1 = find_ordered_height(tx_a1.digest(), &chain_blocks);
            assert_eq!(
                chain_blocks[(ord_a1 - 1) as usize].leader,
                Some(Participant::new(1)),
                "tx_a1 must be ordered by proposer 1"
            );
            assert!(
                find_ordered_height(tx_c0.digest(), &chain_blocks)
                    > find_ordered_height(tx_a2.digest(), &chain_blocks),
                "Carol's spend of Alice's credit must be ordered after Alice's credit block",
            );

            // Balances: Alice 1000 - 120 - 80 - 50 = 750 (nonce 3),
            // Bob 100 + 120 + 80 + 50 - 25 = 325 (nonce 1), Carol 50 - 50 + 25 = 25 (nonce 1).
            assert_honest_convergence(
                &refs,
                h + 1,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 750,
                            nonce: 3,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 325,
                            nonce: 1,
                            bitmap: 0,
                        },
                    ),
                    (
                        carol,
                        AccountState {
                            balance: 25,
                            nonce: 1,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
        });
    });
}
// Pins Consistency, Liveness, and Input Authenticity for the 4f-key tightness bound with
// f = 1 Byzantine validator, partially valid tags, and lying all-no and all-yes reports.
#[test]
fn e2e_tightness_4f_partial_tags_and_lying_validators() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys_no = CommitteeKeys::generate(6, &mut rng);
        let keys_yes = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 500), (bob, 500)];

        // v5 lies all-no, v2 has higher link latency so R collects {v0, v1, v3, v4, v5}.
        let alice_sk1 = alice_sk.clone();
        let bob_sk1 = bob_sk;
        let genesis1 = genesis.clone();
        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            // Keep deterministic runtime ticking while validator 0's Rayon pool runs async tasks.
            let _rayon_tick = context.child("rayon_tick").spawn(|c| async move {
                loop {
                    std::thread::yield_now();
                    c.sleep(Duration::from_millis(1)).await;
                }
            });
            let store = MemoryStore::new();
            let (_net, oracle) =
                setup_p2p(&context, &keys_no.participants, Some(2), TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                let lie = (i == 5).then_some(false);
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys_no,
                        i,
                        "e2e_no",
                        "r1",
                        21_000 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis1,
                        lie,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let honest: Vec<&Validator<deterministic::Context>> = nodes[..5].iter().collect();

            // Alice starts with keys from only 4f = 4 validators {v0, v1, v2, v5} (v3, v4
            // unreachable).
            let mut overrides = HashMap::new();
            overrides.insert(3, localhost(29_993));
            overrides.insert(4, localhost(29_994));
            let alice_vals = client_validators(&keys_no, &nodes, &overrides);
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice",
                alice_sk1,
                alice_vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while [0u32, 1, 2, 5]
                .iter()
                .any(|&i| alice_c.key(Participant::new(i), Epoch::zero()).is_none())
            {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(alice_c.choose_epoch(), None);

            // Build a 4f-tagged submission targeted at v0 and submit directly over Alice's session.
            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 40,
            };
            let d0 = tx0.digest();
            let mut tags_4f = Tags::new(TAG_BITS);
            for i in 0..6u32 {
                let tag =
                    alice_c
                        .key(Participant::new(i), Epoch::zero())
                        .map_or_else(Tag::zero, |k| {
                            k.tag(
                                Binding::None,
                                Epoch::zero(),
                                Participant::new(0),
                                &d0,
                                TAG_BITS,
                            )
                        });
                tags_4f.push(&tag);
            }
            assert_eq!(
                alice_c
                    .submit(
                        Participant::new(0),
                        Submission {
                            transaction: tx0,
                            tags: tags_4f
                        }
                    )
                    .await
                    .unwrap(),
                Ok(()),
            );
            // With v5 lying no, v3 and v4 missing keys, and slow v2 outside R, only 2 < 2f + 1 vote
            // yes -> Rejected in the executor archive.
            let (_, out0) = wait_block_tx_outcome(&context, &honest[0].chain, 1, d0).await;
            assert_eq!(out0, Outcome::Rejected);

            // Alice obtains 1 more key (v3 -> 4f + 1 = 5 keys) and submits directly to proposer
            // v1, confirming Applied over her live BlockStream.
            alice_c.set_validator_address(Participant::new(3), nodes[3].session_addr);
            while alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let sub_retry = alice_c.build_submission(tx0, Participant::new(1)).unwrap();
            assert_eq!(
                alice_c
                    .submit(Participant::new(1), sub_retry)
                    .await
                    .unwrap(),
                Ok(())
            );
            wait_client_stream_applied(&context, &alice_c, &tx0).await;

            // Partial tags: Bob tags only for {v0, v1, v2} (zero tags for v3..v5), and all honest
            // validators agree.
            let bob_vals = client_validators(&keys_no, &nodes, &HashMap::new());
            let (bob_c, _bh) = spawn_client(
                &context,
                "bob",
                bob_sk1,
                bob_vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while bob_c.connected_count() < 6 || bob_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let tx_partial = Transaction {
                account: bob,
                epoch: Epoch::zero(),
                nonce: 0,
                to: alice,
                amount: 15,
            };
            let dp = tx_partial.digest();
            let mut tags_partial = Tags::new(TAG_BITS);
            for i in 0..6u32 {
                let tag = if i < 3 {
                    bob_c.key(Participant::new(i), Epoch::zero()).unwrap().tag(
                        Binding::None,
                        Epoch::zero(),
                        Participant::new(0),
                        &dp,
                        TAG_BITS,
                    )
                } else {
                    Tag::zero()
                };
                tags_partial.push(&tag);
            }
            assert_eq!(
                bob_c
                    .submit(
                        Participant::new(0),
                        Submission {
                            transaction: tx_partial,
                            tags: tags_partial
                        }
                    )
                    .await
                    .unwrap(),
                Ok(()),
            );
            let (_, got_outcome) = wait_block_tx_outcome(&context, &honest[0].chain, 1, dp).await;

            let h = highest_common_height(&honest).await + 1;
            wait_executed_height(&context, &honest, h).await;
            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> = HashMap::new();
            allowed.entry(alice).or_default().insert(d0);
            allowed.entry(bob).or_default().insert(dp);
            let (exp_a, exp_b) = if got_outcome == Outcome::Applied {
                (
                    AccountState {
                        balance: 475,
                        nonce: 1,
                        bitmap: 0,
                    },
                    AccountState {
                        balance: 525,
                        nonce: 1,
                        bitmap: 0,
                    },
                )
            } else {
                (
                    AccountState {
                        balance: 460,
                        nonce: 1,
                        bitmap: 0,
                    },
                    AccountState {
                        balance: 540,
                        nonce: 0,
                        bitmap: 0,
                    },
                )
            };
            assert_honest_convergence(&honest, h, &[(alice, exp_a), (bob, exp_b)], &allowed).await;
        });

        // v5 lies all-yes. The forged tx is still Rejected and the honest one still Applied.
        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            // Keep deterministic runtime ticking while validator 0's Rayon pool runs async tasks.
            let _rayon_tick = context.child("rayon_tick").spawn(|c| async move {
                loop {
                    std::thread::yield_now();
                    c.sleep(Duration::from_millis(1)).await;
                }
            });
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys_yes.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                let lie = (i == 5).then_some(true);
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys_yes,
                        i,
                        "e2e_yes",
                        "r1",
                        21_100 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        lie,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let honest: Vec<&Validator<deterministic::Context>> = nodes[..5].iter().collect();
            let vals = client_validators(&keys_yes, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_y",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Insert forged tx for Alice (all-zero tags) directly into v1's pool.
            let forged = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 300,
            };
            let mut zero_tags = Tags::new(TAG_BITS);
            for _ in 0..6 {
                zero_tags.push(&Tag::zero());
            }
            assert_eq!(
                nodes[1].pool.insert(Submission {
                    transaction: forged,
                    tags: zero_tags
                }),
                InsertResult::Inserted
            );

            // Alice's honest transfer settles Applied while the forged tx is ordered and Rejected.
            let tx_honest = alice_c
                .submit_until_applied(bob, 0, 50, Duration::from_secs(12), Duration::from_secs(12))
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx_honest);
            let forged_d = forged.digest();
            let mut h = highest_common_height(&honest).await;
            let mut saw_forged_rejected = false;
            while !saw_forged_rejected {
                h += 1;
                wait_executed_height(&context, &honest, h).await;
                for hh in 1..=h {
                    let blk = honest[0].chain.block_at(Height::new(hh)).await.unwrap();
                    if blk
                        .inner()
                        .settled()
                        .expect("store-enabled executed block retains settled")
                        .contains(&(alice, forged_d, Outcome::Rejected))
                    {
                        saw_forged_rejected = true;
                        break;
                    }
                }
            }
            // Honest Checkers durably recorded the rejection for v1's forged proposal.
            let k0 = honest[0]
                .checker
                .key(Epoch::zero(), alice)
                .await
                .unwrap()
                .unwrap();
            let valid_forged_tag = k0.tag(
                Binding::None,
                Epoch::zero(),
                Participant::new(1),
                &forged_d,
                TAG_BITS,
            );
            assert_eq!(
                honest[0]
                    .checker
                    .check_block(
                        Participant::new(1),
                        vec![(Epoch::zero(), alice, forged_d, valid_forged_tag)]
                    )
                    .await
                    .unwrap(),
                vec![false],
            );
            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            allowed.entry(alice).or_default().insert(tx_honest.digest());
            assert_honest_convergence(
                &honest,
                h,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 450,
                            nonce: 1,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 550,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
        });
    });
}

// Pins Consistency, Liveness, and Input Authenticity across a one-validator restart and a
// full-committee restart on fresh session ports, which preserve keys, rejections, executed chain,
// and QMDB account state.
#[test]
fn e2e_restart_one_and_restart_all() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 0)];

        let store = MemoryStore::new();
        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(113)
                .with_timeout(Some(Duration::from_secs(120))),
        );
        let ((h_before_all, v5_key_before, forged_tx, tx0_digest, pre_tops), checkpoint) = {
            let signers = keys.signers.clone();
            let participants = keys.participants.clone();
            let alice_sk1 = alice_sk.clone();
            let genesis1 = genesis.clone();
            let store1 = store.clone();
            runner.start_and_recover(move |context| async move {
                let k = CommitteeKeys {
                    signers,
                    participants,
                };
                let (_net, oracle) = setup_p2p(&context, &k.participants, None, TAG_BITS).await;
                let mut nodes = Vec::new();
                for i in 0..6usize {
                    nodes.push(
                        spawn_node(
                            &context,
                            &oracle,
                            &k,
                            i,
                            "e2e_re",
                            "r1",
                            22_000 + i as u16,
                            Binding::None,
                            TAG_BITS,
                            NZU64!(100),
                            &genesis1,
                            None,
                            Some(store1.clone()),
                        )
                        .await,
                    );
                }
                let vals = client_validators(&k, &nodes, &HashMap::new());
                let (alice_c, _ah) = spawn_client(
                    &context,
                    "alice",
                    alice_sk1,
                    vals,
                    Binding::None,
                    TAG_BITS,
                    Some(store1.clone()),
                );
                while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero())
                {
                    context.sleep(Duration::from_millis(10)).await;
                }
                let v5_key_before = alice_c.key(Participant::new(5), Epoch::zero()).unwrap();

                // Trigger a forged rejection at v5 (and all peers) before stopping v5.
                let forged = Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 77,
                    to: bob,
                    amount: 1,
                };
                let mut zero_tags = Tags::new(TAG_BITS);
                for _ in 0..6 {
                    zero_tags.push(&Tag::zero());
                }
                assert_eq!(
                    nodes[0].pool.insert(Submission {
                        transaction: forged,
                        tags: zero_tags
                    }),
                    InsertResult::Inserted
                );

                // Settle honest transfer 0 before stopping v5.
                let tx0 = alice_c
                    .submit_until_applied(
                        bob,
                        0,
                        100,
                        Duration::from_secs(12),
                        Duration::from_secs(12),
                    )
                    .await
                    .unwrap();
                assert_stream_confirmed(&alice_c, &tx0);
                // Wait until node 0's block carrying forged settles as Rejected at v5 before
                // stopping v5 so the post-restart assertion below observes the durable rejection
                // regardless of scheduling order.
                let (forged_h, forged_out) =
                    wait_block_tx_outcome(&context, &nodes[5].chain, 1, forged.digest()).await;
                assert_eq!(forged_out, Outcome::Rejected);
                let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let h0 = highest_common_height(&refs).await.max(forged_h) + 1;
                wait_executed_height(&context, &refs, h0).await;

                // Stop v5, let v0..v4 advance 3 heights, then restart v5 on a fresh session port.
                let v5 = nodes.pop().unwrap();
                v5.stop().await;
                let five: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                wait_executed_height(&context, &five, h0 + 3).await;

                let v5_re = spawn_node(
                    &context,
                    &oracle,
                    &k,
                    5,
                    "e2e_re",
                    "r2",
                    22_105,
                    Binding::None,
                    TAG_BITS,
                    NZU64!(100),
                    &genesis1,
                    None,
                    Some(store1.clone()),
                )
                .await;
                assert!(
                    v5_re.pool.processed_height() >= Height::new(h0),
                    "restarted validator pool must be seeded from resumed executed tip (got {}, expected >= {h0})",
                    v5_re.pool.processed_height().get(),
                );
                nodes.push(v5_re);
                alice_c.set_validator_address(Participant::new(5), nodes[5].session_addr);
                while alice_c.connected_count() < 6 {
                    context.sleep(Duration::from_millis(10)).await;
                }
                // Restarted v5 keeps its pre-restart key, and the forged rejection survives.
                let k5_after = nodes[5]
                    .checker
                    .key(Epoch::zero(), alice)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(k5_after.as_bytes(), v5_key_before.as_bytes());
                let valid_forged_tag = k5_after.tag(
                    Binding::None,
                    Epoch::zero(),
                    Participant::new(0),
                    &forged.digest(),
                    TAG_BITS,
                );
                assert_eq!(
                    nodes[5]
                        .checker
                        .check_block(
                            Participant::new(0),
                            vec![(Epoch::zero(), alice, forged.digest(), valid_forged_tag)]
                        )
                        .await
                        .unwrap(),
                    vec![false],
                );

                let all_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let h1 = h0 + 5;
                wait_executed_height(&context, &all_refs, h1).await;
                wait_and_verify_store_range(&context, &store1, &k, h1).await;
                let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                    HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
                allowed.entry(alice).or_default().insert(tx0.digest());
                assert_honest_convergence(
                    &all_refs,
                    h1,
                    &[
                        (
                            alice,
                            AccountState {
                                balance: 900,
                                nonce: 1,
                                bitmap: 0,
                            },
                        ),
                        (
                            bob,
                            AccountState {
                                balance: 100,
                                nonce: 0,
                                bitmap: 0,
                            },
                        ),
                    ],
                    &allowed,
                )
                .await;

                // Record each validator's pre-restart store top and clear put history immediately
                // before returning so no post-snapshot writes run before the full restart.
                let mut pre_tops = Vec::with_capacity(6);
                for i in 0..6u32 {
                    let p = Participant::new(i);
                    let start = Bytes::copy_from_slice(&encode_key(p, Height::new(1)));
                    let end = Bytes::copy_from_slice(&encode_key(p, Height::new(u64::MAX)));
                    let (top_key, _) = store1
                        .last(start, end)
                        .await
                        .unwrap()
                        .expect("validator published before full restart");
                    let (decoded_p, top_h) = decode_key(&top_key).expect("stored key decodes");
                    assert_eq!(decoded_p, p);
                    assert!(top_h.get() >= h1);
                    pre_tops.push(top_h.get());
                }
                store1.clear_put_history();
                (h1, v5_key_before, forged, tx0.digest(), pre_tops)
            })
        };

        // Restart ALL 6 validators at once from the recovered checkpoint on fresh ports.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                let node = spawn_node(
                    &context,
                    &oracle,
                    &keys,
                    i,
                    "e2e_re",
                    "all2",
                    22_200 + i as u16,
                    Binding::None,
                    TAG_BITS,
                    NZU64!(100),
                    &genesis,
                    None,
                    Some(store.clone()),
                )
                .await;
                assert!(
                    node.pool.processed_height() >= Height::new(h_before_all),
                    "restarted validator {i} pool must be seeded from resumed executed tip (got {}, expected >= {h_before_all})",
                    node.pool.processed_height().get(),
                );
                nodes.push(node);
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice2",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                alice_c
                    .key(Participant::new(5), Epoch::zero())
                    .unwrap()
                    .as_bytes(),
                v5_key_before.as_bytes()
            );
            // Forged rejection also survived full-committee restart.
            let valid_forged_tag = v5_key_before.tag(
                Binding::None,
                Epoch::zero(),
                Participant::new(0),
                &forged_tx.digest(),
                TAG_BITS,
            );
            assert_eq!(
                nodes[5]
                    .checker
                    .check_block(
                        Participant::new(0),
                        vec![(Epoch::zero(), alice, forged_tx.digest(), valid_forged_tag)]
                    )
                    .await
                    .unwrap(),
                vec![false],
            );

            let tx1 = alice_c
                .submit_until_applied(
                    bob,
                    1,
                    250,
                    Duration::from_secs(12),
                    Duration::from_secs(12),
                )
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx1);
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_final = highest_common_height(&refs).await.max(h_before_all + 2) + 1;
            wait_executed_height(&context, &refs, h_final).await;
            wait_and_verify_store_range(&context, &store, &keys, h_final).await;

            // After full-committee restart, no validator re-puts heights at or below its
            // pre-restart store top.
            let puts = store.put_history();
            assert!(
                !puts.is_empty(),
                "restarted validators must publish new heights"
            );
            for batch in &puts {
                for (key, _) in batch {
                    let (participant, height) = decode_key(key).expect("published key decodes");
                    let idx = participant.get() as usize;
                    assert!(
                        height.get() > pre_tops[idx],
                        "validator {idx} re-put height {} at or below pre-restart top {}",
                        height.get(),
                        pre_tops[idx]
                    );
                }
            }
            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            allowed.entry(alice).or_default().insert(tx0_digest);
            allowed.entry(alice).or_default().insert(tx1.digest());
            assert_honest_convergence(
                &refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 650,
                            nonce: 2,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 350,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;

            // Every height 1..=h_final is in the store after both the single and full restarts.
            let mut replay = BlockStream::new(
                store.clone(),
                context.child("restart_replay"),
                keys.participants.clone(),
                MAX_TXS,
                Some(1),
                StreamConfig::default(),
            );
            let mut seen = HashSet::new();
            while seen.len() < h_final as usize {
                let blk = replay.next().await.expect("replay stream stays open");
                if blk.height.get() <= h_final {
                    seen.insert(blk.height.get());
                }
            }
            for h in 1..=h_final {
                assert!(seen.contains(&h), "missing height {h} after restarts");
            }
        });
    });
}

// Pins Consistency, Liveness, and Input Authenticity at committee size n = 11 (f = 2) under
// Binding::None with the derived tag width.
#[test]
fn e2e_n11_f2_honest_run() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(11, &mut rng);
        let n11_bits = tag_bits(11, SECURITY_BITS, LOG2_TRANSACTIONS, Binding::None)
            .expect("n=11 Binding::None tag width");
        // At n = 11 both Binding::None and Binding::Proposer give 66 bits, so tag width alone
        // does not distinguish them. Submitting proposer-1 tags to proposer 0 pins Binding::None.
        assert_eq!(n11_bits, 66);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 500)];

        deterministic::Runner::timed(Duration::from_secs(180)).start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, n11_bits).await;
            let mut nodes = Vec::new();
            for i in 0..11usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e11",
                        "r1",
                        23_000 + i as u16,
                        Binding::None,
                        n11_bits,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice11",
                alice_sk,
                vals,
                Binding::None,
                n11_bits,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 11 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Build tags for proposer 1 and submit to proposer 0. Under Binding::Proposer this is
            // rejected with BadOwnTag. Under Binding::None it is accepted and applied.
            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 125,
            };
            let sub0 = alice_c.build_submission(tx0, Participant::new(1)).unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(0), sub0).await.unwrap(),
                Ok(())
            );
            wait_client_stream_applied(&context, &alice_c, &tx0).await;

            let tx1 = alice_c
                .submit_until_applied(bob, 1, 75, Duration::from_secs(12), Duration::from_secs(12))
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx1);
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h = highest_common_height(&refs).await + 1;
            wait_executed_height(&context, &refs, h).await;
            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            allowed.entry(alice).or_default().insert(tx0.digest());
            allowed.entry(alice).or_default().insert(tx1.digest());
            assert_honest_convergence(
                &refs,
                h,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 300,
                            nonce: 2,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 200,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
        });
    });
}

// Pins Consistency, Liveness, Input Authenticity, and bounded state across at least four short
// key epochs while a Byzantine leader keeps forging.
#[test]
fn e2e_short_key_epochs_and_bounded_state() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 1000)];

        deterministic::Runner::timed(Duration::from_secs(180)).start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            // Key epochs of 8 heights: 0..8 epoch 0, 8..16 epoch 1, 16..24 epoch 2, 24..32 epoch 3.
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_ep",
                        "r1",
                        24_000 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(8),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_ep",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );

            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> = HashMap::from([
                (alice, HashSet::new()),
                (bob, HashSet::new()),
            ]);
            let mut nonce = 0u64;
            let mut forged_digests = Vec::new();
            let mut prev_ep_tx_digest = None;
            let mut stale_digest = None;
            let mut stale_inserted_h = 0u64;
            let mut v5_stopped = false;

            // Drive transfers across epochs 0..=3 while Byzantine v1 keeps forging in each epoch.
            for ep in 0..4u64 {
                let target_ep = Epoch::new(ep);
                while alice_c.choose_epoch().is_none_or(|e| e < target_ep) {
                    context.sleep(Duration::from_millis(20)).await;
                }

                // Stop v5 in epoch 0 after height 2 so it falls > ack_window (8) blocks and
                // multiple key epochs behind, then restart it in epoch 3 to test catch-up.
                if ep == 0 {
                    let all_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                    wait_executed_height(&context, &all_refs, 2).await;
                    let v5 = nodes.pop().unwrap();
                    v5.stop().await;
                    v5_stopped = true;
                }

                // Restart far-behind v5 once epoch 3 begins (more than 20 heights behind).
                if ep == 3 && v5_stopped {
                    let v5_re = spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        5,
                        "e2e_ep",
                        "r2",
                        24_105,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(8),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await;
                    nodes.push(v5_re);
                    alice_c.set_validator_address(Participant::new(5), nodes[5].session_addr);
                    v5_stopped = false;
                }

                // Byzantine leader v1 inserts a forged submission for Alice in the current epoch.
                let forged = Transaction { account: alice, epoch: target_ep, nonce: 100 + ep, to: bob, amount: 50 };
                forged_digests.push(forged.digest());
                let mut zero_tags = Tags::new(TAG_BITS);
                for _ in 0..6 {
                    zero_tags.push(&Tag::zero());
                }
                assert_eq!(
                    nodes[1].pool.insert(Submission { transaction: forged, tags: zero_tags.clone() }),
                    InsertResult::Inserted,
                );

                // In epoch 1, explicitly submit a transfer tagged for epoch 0 (e) and verify it
                // settles Applied during epoch 1 (e + 1) on the stream.
                if ep == 1 {
                    let mut ep1_stream = BlockStream::new(
                        store.clone(),
                        context.child("ep1_stream"),
                        keys.participants.clone(),
                        MAX_TXS,
                        Some(1),
                        StreamConfig::default(),
                    );
                    let tx_prev = Transaction { account: alice, epoch: Epoch::zero(), nonce, to: bob, amount: 20 };
                    let sub_prev = alice_c.build_submission(tx_prev, Participant::new(0)).unwrap();
                    allowed.entry(alice).or_default().insert(tx_prev.digest());
                    assert_eq!(alice_c.submit(Participant::new(0), sub_prev).await.unwrap(), Ok(()));
                    assert!(wait_stream_tx(&mut ep1_stream, tx_prev).await);
                    prev_ep_tx_digest = Some(tx_prev.digest());
                    nonce += 1;
                }

                // At epoch 2, insert a stale epoch-0 submission into honest v0's pool. End-to-end
                // it is never proposed (isolated leader epoch filter without pruning is pinned in
                // application::tests).
                if ep == 2 {
                    let stale = Transaction { account: alice, epoch: Epoch::zero(), nonce: 200, to: bob, amount: 1 };
                    stale_digest = Some(stale.digest());
                    let active_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                    stale_inserted_h = highest_common_height(&active_refs).await;
                    let _ = nodes[0].pool.insert(Submission { transaction: stale, tags: zero_tags });
                }

                // Honest transfer settles Applied over BlockStream in every epoch.
                let tx = alice_c
                    .submit_until_applied(
                        bob,
                        nonce,
                        20,
                        Duration::from_secs(12),
                        Duration::from_secs(12),
                    )
                    .await
                    .unwrap();
                assert_stream_confirmed(&alice_c, &tx);
                allowed.entry(alice).or_default().insert(tx.digest());
                nonce += 1;
            }

            // Wait for all 6 validators, including the restarted v5, to catch up past epoch 3.
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let mut h_end = highest_common_height(&refs).await.max(32) + 1;
            wait_executed_height(&context, &refs, h_end).await;

            // Insert a forged tx at the current post-catch-up tip epoch so its rejection stays
            // inside [floor, T + 1] when we inspect every validator's Checker stats.
            let cur_tip = nodes[0].checker.tip().await.unwrap();
            let final_forged = Transaction { account: alice, epoch: cur_tip, nonce: 199, to: bob, amount: 50 };
            let final_forged_d = final_forged.digest();
            forged_digests.push(final_forged_d);
            let mut zero_tags = Tags::new(TAG_BITS);
            for _ in 0..6 {
                zero_tags.push(&Tag::zero());
            }
            assert_eq!(
                nodes[1].pool.insert(Submission { transaction: final_forged, tags: zero_tags }),
                InsertResult::Inserted,
            );
            let mut saw_final_forged = false;
            while !saw_final_forged {
                h_end += 1;
                wait_executed_height(&context, &refs, h_end).await;
                if nodes[0]
                    .chain
                    .block_at(Height::new(h_end))
                    .await
                    .unwrap()
                    .inner()
                    .settled()
                    .expect("store-enabled executed block retains settled")
                    .contains(&(alice, final_forged_d, Outcome::Rejected))
                {
                    saw_final_forged = true;
                }
            }

            // Assert the epoch-0 tagged transfer was ordered in an epoch-1 block (heights 8..16).
            let prev_d = prev_ep_tx_digest.unwrap();
            let mut ordered_in_ep1 = false;
            for h in 8..16u64 {
                let blk = nodes[0].chain.block_at(Height::new(h)).await.unwrap();
                if blk
                    .inner()
                    .pending()
                    .expect("store-enabled executed block retains pending")
                    .iter()
                    .any(|tx| tx.digest() == prev_d)
                {
                    ordered_in_ep1 = true;
                    break;
                }
            }
            assert!(ordered_in_ep1, "epoch-0 tagged transfer must be ordered in an epoch-1 block");

            // Assert at least one forged submission was actually ordered and settled Rejected.
            let mut forged_rejected_count = 0usize;
            for h in 1..=h_end {
                let blk = nodes[0].chain.block_at(Height::new(h)).await.unwrap();
                for &fd in &forged_digests {
                    if blk
                        .inner()
                        .settled()
                        .expect("store-enabled executed block retains settled")
                        .contains(&(alice, fd, Outcome::Rejected))
                    {
                        forged_rejected_count += 1;
                    }
                }
            }
            assert!(forged_rejected_count >= 1, "expected at least one forged tx settled Rejected");

            // Verify the stale epoch-0 transaction was never proposed once epoch 2 began.
            let stale_d = stale_digest.unwrap();
            for h in (stale_inserted_h + 1)..=h_end {
                let blk = nodes[0].chain.block_at(Height::new(h)).await.unwrap();
                assert!(
                    !blk
                        .inner()
                        .pending()
                        .expect("store-enabled executed block retains pending")
                        .iter()
                        .any(|tx| tx.digest() == stale_d),
                    "honest leader proposed stale transaction 2 epochs back at height {h}"
                );
            }

            // Verify every validator's Checker pruned seeds and rejections below floor, stayed <= 3
            // epochs, and a quorum (>= n - f = 5) actually recorded non-empty rejections.
            let mut with_rejections = 0usize;
            for (idx, node) in nodes.iter().enumerate() {
                let tip = node.checker.tip().await.unwrap();
                assert!(tip >= Epoch::new(3), "expected Checker tip >= 3 on v{idx}, got {tip:?}");
                let floor = tip.saturating_sub(EpochDelta::new(1));
                let (seed_epochs, rej_epochs) = node.checker.stats().await.unwrap();
                assert!(seed_epochs.len() <= 3 && seed_epochs.iter().all(|&e| e >= floor));
                assert!(rej_epochs.len() <= 3 && rej_epochs.iter().all(|&e| e >= floor));
                if !rej_epochs.is_empty() {
                    with_rejections += 1;
                }
            }
            assert!(
                with_rejections >= 5,
                "expected at least quorum (5) validators to hold recorded rejections, got {with_rejections}",
            );

            // All 6 validators, including the restarted v5, published and verified 1..=h_end.
            wait_and_verify_store_range(&context, &store, &keys, h_end).await;

            // 5 honest transfers of 20 each (4 per-epoch + 1 epoch-0-in-epoch-1) = 100 transferred.
            assert_honest_convergence(
                &refs,
                h_end,
                &[
                    (alice, AccountState {
                        balance: 900,
                        nonce: 5,
                        bitmap: 0,
                    }),
                    (bob, AccountState {
                        balance: 100,
                        nonce: 0,
                        bitmap: 0,
                    }),
                ],
                &allowed,
            )
            .await;
        });
    });
}

// Pins Consistency, Liveness, and Input Authenticity over real authenticated lookup p2p
// networking (SAKE V1 + ML-KEM-768 + ML-DSA-65 + CUPS V1) through validator::start_network.
#[test]
fn e2e_lookup_network_six_validators_and_user() {
    use crate::validator::{NetworkConfig, start_network};
    use commonware_utils::ordered::Map;

    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 500)];

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            // Keep deterministic runtime ticking while validator 0's Rayon pool runs async tasks.
            let _rayon_tick = context.child("rayon_tick").spawn(|c| async move {
                loop {
                    std::thread::yield_now();
                    c.sleep(Duration::from_millis(1)).await;
                }
            });
            let store = MemoryStore::new();
            let peers = Map::try_from(
                keys.participants
                    .iter()
                    .enumerate()
                    .map(|(i, pk)| (pk.clone(), localhost(25_000 + i as u16)))
                    .collect::<Vec<_>>(),
            )
            .unwrap();

            let mut nodes = Vec::new();
            for i in 0..6usize {
                let mut vcfg = ValidatorConfig::default_with(
                    keys.signers[i].clone(),
                    keys.participants.clone(),
                    format!("e2e_lookup_v{i}"),
                    localhost(26_000 + i as u16),
                    Binding::None,
                    TAG_BITS,
                    MAX_TXS,
                    NZU64!(100),
                    genesis.clone(),
                );
                vcfg.leader_timeout = Duration::from_secs(2);
                vcfg.certification_timeout = Duration::from_secs(4);
                vcfg.timeout_retry = Duration::from_secs(10);
                let vcfg = vcfg.with_store(Some(store.clone()));
                let node = start_network(
                    context.child("val").with_attribute("index", i),
                    NetworkConfig {
                        validator: vcfg,
                        p2p_listen: localhost(25_000 + i as u16),
                        peers: peers.clone(),
                    },
                )
                .await
                .unwrap();
                nodes.push(node);
            }

            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_lookup",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let tx = alice_c
                .submit_until_applied(bob, 0, 75, Duration::from_secs(12), Duration::from_secs(12))
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx);
            let h = highest_common_height(&refs).await + 1;
            wait_executed_height(&context, &refs, h).await;
            wait_and_verify_store_range(&context, &store, &keys, h).await;

            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            allowed.entry(alice).or_default().insert(tx.digest());
            assert_honest_convergence(
                &refs,
                h,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 425,
                            nonce: 1,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 75,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;

            // Stop validators while a client is actively issuing Request::Account in a tight
            // loop: session tasks detach and drain before stateful stops, with zero panics.
            let q_client = alice_c.clone();
            let q_task = context.child("acct_hammer").spawn(move |qctx| async move {
                for _ in 0..40 {
                    let _ = q_client.query_account().await;
                    qctx.sleep(Duration::from_millis(5)).await;
                }
            });
            context.sleep(Duration::from_millis(20)).await;
            for node in nodes {
                node.stop().await;
            }
            q_task.abort();
            let _ = q_task.await;
        });
    });
}

// Store down while transfers run: consensus and execution proceed, the client still confirms by
// the Request::Account nonce rule, and after the Store returns every validator catches up with no
// gaps across 1..=target_h.
#[test]
fn e2e_store_down_confirms_by_nonce_then_catches_up_store() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 0)];

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            // Keep deterministic runtime ticking while validator 0's Rayon pool runs async tasks.
            let _rayon_tick = context.child("rayon_tick").spawn(|c| async move {
                loop {
                    std::thread::yield_now();
                    c.sleep(Duration::from_millis(1)).await;
                }
            });
            let store = MemoryStore::new();

            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_down",
                        "r1",
                        27_000 + i as u16,
                        Binding::Proposer,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_down",
                alice_sk,
                vals,
                Binding::Proposer,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Start with the Store up until every validator has published at least height 1, then
            // take the Store down so mid-run put failures and catch-up are exercised.
            wait_and_verify_store_range(&context, &store, &keys, 1).await;
            store.set_down(true);

            // Transfers confirm by the Request::Account nonce rule while the Store is down.
            let tx0 = alice_c
                .submit_until_applied(
                    bob,
                    0,
                    120,
                    Duration::from_millis(250),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let tx1 = alice_c
                .submit_until_applied(
                    bob,
                    1,
                    80,
                    Duration::from_millis(250),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            assert_eq!(alice_c.established_nonce(), Some(2));

            let target_h = highest_common_height(&refs).await + 1;
            wait_executed_height(&context, &refs, target_h).await;

            // Bring the Store back, then decode and verify every validator's SignedBlock for
            // 1..=target_h.
            store.set_down(false);
            wait_and_verify_store_range(&context, &store, &keys, target_h).await;

            // Replay stream from sequence 1 accepts every height 1..=target_h and both transfers.
            let mut replay = BlockStream::new(
                store.clone(),
                context.child("down_replay"),
                keys.participants.clone(),
                MAX_TXS,
                Some(1),
                StreamConfig::default(),
            );
            let mut seen = HashSet::new();
            let mut saw_tx0 = false;
            let mut saw_tx1 = false;
            while seen.len() < target_h as usize {
                let blk = replay.next().await.expect("replay stream stays open");
                if blk.height.get() <= target_h {
                    seen.insert(blk.height.get());
                }
                if blk.transactions.contains(&(tx0, true)) {
                    saw_tx0 = true;
                }
                if blk.transactions.contains(&(tx1, true)) {
                    saw_tx1 = true;
                }
            }
            for h in 1..=target_h {
                assert!(seen.contains(&h), "replay missing height {h}");
            }
            assert!(
                saw_tx0 && saw_tx1,
                "replay must contain both applied transfers"
            );

            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            allowed.entry(alice).or_default().insert(tx0.digest());
            allowed.entry(alice).or_default().insert(tx1.digest());
            assert_honest_convergence(
                &refs,
                target_h,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 800,
                            nonce: 2,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 200,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
        });
    });
}

// Pins unbound multi-target submission under Binding::None:
// (a) one target cut off from consensus while keeping its session server up admits the
//     transfer, yet it still applies through another target with no client resubmit timeout,
// (b) a Byzantine target proposing corrupted tags does not suppress or prune valid copies
//     already held by honest leaders (both before and after Rejected settlement),
// (c) the same submission held by three consecutive leaders or a non-consecutive pair
//     (v + 2 and v + 4, with an unrelated leader in between) is included once,
// (d) with fanout 3 across every starting offset of the 6-leader rotation, each transfer is
//     ordered by one of the selected targets for that starting view.
#[test]
fn e2e_unbound_fanout_faults_dedup_and_view_latency() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 2000), (bob, 0)];

        deterministic::Runner::timed(Duration::from_secs(180)).start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_ub",
                        "r1",
                        28_000 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_ub",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6
                || alice_c.choose_epoch() != Some(Epoch::zero())
                || alice_c.established_view().is_none_or(|v| v < View::new(2))
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);

            // (d) Target selection across every starting offset of the 6-leader rotation:
            // each transfer must be ordered by one of the three upcoming leaders selected
            // for its starting view, so a client hardcoded to any single validator fails.
            let mut seen_offsets = HashSet::new();
            let mut nonce = 0u64;
            while seen_offsets.len() < 6 {
                let v_sub = loop {
                    let v = alice_c.established_view().unwrap();
                    if !seen_offsets.contains(&(v.get() % 6)) {
                        break v;
                    }
                    context.sleep(Duration::from_millis(10)).await;
                };
                seen_offsets.insert(v_sub.get() % 6);
                let expected_targets: Vec<Participant> = (1..=3)
                    .map(|k| alice_c.leader_for_view(View::new(v_sub.get() + k)))
                    .collect();
                let tx_lat = alice_c
                    .submit_until_applied(
                        bob,
                        nonce,
                        100,
                        Duration::from_secs(10),
                        Duration::from_secs(15),
                    )
                    .await
                    .unwrap();
                nonce += 1;
                assert_stream_confirmed(&alice_c, &tx_lat);
                allowed.entry(alice).or_default().insert(tx_lat.digest());
                let (order_leader, order_view) = {
                    let mut h = 1u64;
                    loop {
                        if let Some(blk) = nodes[0].chain.block_at(Height::new(h)).await {
                            if blk
                                .inner()
                                .pending()
                                .expect("store-enabled executed block retains pending")
                                .iter()
                                .any(|t| t.digest() == tx_lat.digest())
                            {
                                let consensus_blk = nodes[0]
                                    .marshal
                                    .get_block(Height::new(h))
                                    .await
                                    .expect("finalized consensus block archived");
                                break (
                                    blk.inner().leader.expect("ordering block has a leader"),
                                    consensus_blk.inner().consensus_context().round.view(),
                                );
                            }
                            h += 1;
                        } else {
                            context.sleep(Duration::from_millis(10)).await;
                        }
                    }
                };
                assert!(
                    expected_targets.contains(&order_leader),
                    "expected transfer ordered by one of selected targets {expected_targets:?} for v_sub={}, got {order_leader:?}",
                    v_sub.get(),
                );
                assert!(
                    order_view <= View::new(v_sub.get() + 4),
                    "expected ordering view <= {} (v_sub={} + fanout(3) + 1), got {}",
                    v_sub.get() + 4,
                    v_sub.get(),
                    order_view.get(),
                );
            }

            // (c1) Same submission held by three consecutive leaders is included once.
            let v_dedup = alice_c.established_view().unwrap();
            let l1 = alice_c.leader_for_view(View::new(v_dedup.get() + 2));
            let l2 = alice_c.leader_for_view(View::new(v_dedup.get() + 3));
            let l3 = alice_c.leader_for_view(View::new(v_dedup.get() + 4));
            assert_ne!(l1, l2);
            assert_ne!(l2, l3);
            assert_ne!(l1, l3);
            let tx_dedup3 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 6,
                to: bob,
                amount: 100,
            };
            allowed.entry(alice).or_default().insert(tx_dedup3.digest());
            let sub_dedup3 = alice_c.build_submission(tx_dedup3, l1).unwrap();
            let replies = alice_c.submit_to_targets(&[l1, l2, l3], sub_dedup3).await;
            assert!(replies.iter().all(|(_, r)| matches!(r, Ok(Ok(())))));
            wait_client_stream_applied(&context, &alice_c, &tx_dedup3).await;
            let all_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_after_dedup3 = highest_common_height(&all_refs).await + 6;
            wait_executed_height(&context, &all_refs, h_after_dedup3).await;
            let mut dedup3_inclusions = 0usize;
            for h in 1..=h_after_dedup3 {
                let blk = nodes[0].chain.block_at(Height::new(h)).await.unwrap();
                dedup3_inclusions += blk
                    .inner()
                    .pending()
                    .expect("store-enabled executed block retains pending")
                    .iter()
                    .filter(|t| t.digest() == tx_dedup3.digest())
                    .count();
            }
            assert_eq!(
                dedup3_inclusions, 1,
                "submission held by three consecutive leaders must be included once"
            );

            // (c2) Same submission held by a non-consecutive pair (two views apart, with an
            // unrelated leader in between) is included once even when the first block has
            // already executed at the second leader (grandparent at walk_floor).
            let v_gap = alice_c.established_view().unwrap();
            let (gap_a, gap_b) = (1..=6u64)
                .find_map(|offset| {
                    let va = v_gap.get() + offset;
                    let la = alice_c.leader_for_view(View::new(va));
                    let lmid = alice_c.leader_for_view(View::new(va + 1));
                    let lb = alice_c.leader_for_view(View::new(va + 2));
                    let prior_free = (v_gap.get()..va)
                        .all(|v| alice_c.leader_for_view(View::new(v)) != la
                            && alice_c.leader_for_view(View::new(v)) != lb);
                    (offset >= 2 && prior_free && la != lmid && lb != lmid && la != lb)
                        .then_some((la, lb))
                })
                .expect("find non-consecutive upcoming leader pair");
            let tx_gap = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 7,
                to: bob,
                amount: 100,
            };
            allowed.entry(alice).or_default().insert(tx_gap.digest());
            let sub_gap = alice_c.build_submission(tx_gap, gap_a).unwrap();
            let replies = alice_c.submit_to_targets(&[gap_a, gap_b], sub_gap).await;
            assert!(replies.iter().all(|(_, r)| matches!(r, Ok(Ok(())))));
            wait_client_stream_applied(&context, &alice_c, &tx_gap).await;
            let all_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_after_gap = highest_common_height(&all_refs).await + 6;
            wait_executed_height(&context, &all_refs, h_after_gap).await;
            let mut gap_inclusions = 0usize;
            for h in 1..=h_after_gap {
                let blk = nodes[0].chain.block_at(Height::new(h)).await.unwrap();
                gap_inclusions += blk
                    .inner()
                    .pending()
                    .expect("store-enabled executed block retains pending")
                    .iter()
                    .filter(|t| t.digest() == tx_gap.digest())
                    .count();
            }
            assert_eq!(
                gap_inclusions, 1,
                "submission held by non-consecutive leaders (v+k, v+k+2) must be included once"
            );

            // (b) Byzantine target proposes corrupted tags while honest upcoming leaders
            // already hold the valid copies in their pools beforehand. Both transfers settle
            // Rejected for the Byzantine block and Applied through the honest leaders with no
            // new submission: honest_next rescues tx_byz1 while the corrupted block is still
            // an unsettled ancestor, and honest_later rescues tx_byz2 after Rejected settled.
            let v_byz_base = alice_c.established_view().unwrap();
            let vb = v_byz_base.get() + 2;
            let byz = alice_c.leader_for_view(View::new(vb));
            let honest_next = alice_c.leader_for_view(View::new(vb + 1));
            let honest_later = alice_c.leader_for_view(View::new(vb + 3));
            assert_ne!(byz, honest_next);
            assert_ne!(byz, honest_later);
            assert_ne!(honest_next, honest_later);
            let tx_byz1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 8,
                to: bob,
                amount: 100,
            };
            let tx_byz2 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 9,
                to: bob,
                amount: 100,
            };
            allowed.entry(alice).or_default().insert(tx_byz1.digest());
            allowed.entry(alice).or_default().insert(tx_byz2.digest());
            let mut zero_tags = Tags::new(TAG_BITS);
            for _ in 0..6 {
                zero_tags.push(&Tag::zero());
            }
            // Submit valid copies to honest leaders BEFORE the Byzantine block is proposed.
            let sub_good1 = alice_c.build_submission(tx_byz1, honest_next).unwrap();
            let sub_good2 = alice_c.build_submission(tx_byz2, honest_later).unwrap();
            assert_eq!(alice_c.submit(honest_next, sub_good1).await.unwrap(), Ok(()));
            assert_eq!(
                alice_c.submit(honest_later, sub_good2).await.unwrap(),
                Ok(())
            );
            assert!(nodes[honest_next.get() as usize].pool.contains(&tx_byz1.digest()));
            assert!(nodes[honest_later.get() as usize].pool.contains(&tx_byz2.digest()));
            assert_eq!(
                nodes[byz.get() as usize].pool.insert(Submission {
                    transaction: tx_byz1,
                    tags: zero_tags.clone(),
                }),
                InsertResult::Inserted,
            );
            assert_eq!(
                nodes[byz.get() as usize].pool.insert(Submission {
                    transaction: tx_byz2,
                    tags: zero_tags,
                }),
                InsertResult::Inserted,
            );
            let (h_rej1, out_byz1) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h_after_gap, tx_byz1.digest())
                    .await;
            assert_eq!(out_byz1, Outcome::Rejected);
            let (h_rej2, out_byz2) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h_after_gap, tx_byz2.digest())
                    .await;
            assert_eq!(out_byz2, Outcome::Rejected);
            // With no further submissions, both transfers apply through the honest leaders.
            wait_client_stream_applied(&context, &alice_c, &tx_byz1).await;
            wait_client_stream_applied(&context, &alice_c, &tx_byz2).await;
            let (_, out_app1) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h_rej1 + 1, tx_byz1.digest())
                    .await;
            assert_eq!(out_app1, Outcome::Applied);
            let (_, out_app2) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h_rej2 + 1, tx_byz2.digest())
                    .await;
            assert_eq!(out_app2, Outcome::Applied);

            // (a) One target isolated from consensus while keeping its session server up: it
            // admits the transfer over its open session but never proposes, yet with fanout 3
            // the transfer still applies via another target without hitting resubmit_timeout.
            let v_part = alice_c.established_view().unwrap();
            let part_idx = alice_c
                .leader_for_view(View::new(v_part.get() + 1))
                .get() as usize;
            let part_key = keys.participants[part_idx].clone();
            for (i, peer) in keys.participants.iter().enumerate() {
                if i != part_idx {
                    oracle.remove_link(part_key.clone(), peer.clone()).await.unwrap();
                    oracle.remove_link(peer.clone(), part_key.clone()).await.unwrap();
                }
            }
            let started_a = context.current();
            let tx_a = alice_c
                .submit_until_applied(
                    bob,
                    10,
                    100,
                    Duration::from_secs(12),
                    Duration::from_secs(15),
                )
                .await
                .unwrap();
            let elapsed_a = context.current().duration_since(started_a).unwrap();
            assert!(
                elapsed_a < Duration::from_secs(10),
                "transfer with one partitioned target must apply without hitting resubmit_timeout (took {elapsed_a:?})"
            );
            assert!(
                nodes[part_idx].pool.contains(&tx_a.digest()),
                "partitioned target session server must stay up and admit tx_a"
            );
            allowed.entry(alice).or_default().insert(tx_a.digest());

            let live_refs: Vec<&Validator<deterministic::Context>> = nodes
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != part_idx)
                .map(|(_, node)| node)
                .collect();
            let h_final = highest_common_height(&live_refs).await + 1;
            wait_executed_height(&context, &live_refs, h_final).await;
            assert_honest_convergence(
                &live_refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 900,
                            nonce: 11,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 1100,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
        });
    });
}

// Pins duplicate chain inclusion: when the same transfer is ordered in two finalized blocks,
// the chain records one Applied and one Dropped, state changes once, and the client reports
// the transfer applied even after observing the later Dropped block.
#[test]
fn e2e_duplicate_inclusion_produces_applied_and_dropped_and_client_confirms() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 0)];

        deterministic::Runner::timed(Duration::from_secs(180)).start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_dup",
                        "r1",
                        28_500 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_dup",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // First inclusion applies nonce 0.
            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 100,
            };
            let sub0 = alice_c.build_submission(tx0, Participant::new(0)).unwrap();
            assert_eq!(
                alice_c
                    .submit(Participant::new(0), sub0.clone())
                    .await
                    .unwrap(),
                Ok(())
            );
            wait_client_stream_applied(&context, &alice_c, &tx0).await;
            let (h_app, out_app) =
                wait_block_tx_outcome(&context, &nodes[0].chain, 1, tx0.digest()).await;
            assert_eq!(out_app, Outcome::Applied);
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            wait_executed_height(&context, &refs, h_app + 1).await;

            // Re-insert the same valid submission into a later leader's pool so it is ordered
            // in a second block and settles as Dropped.
            assert_eq!(nodes[1].pool.insert(sub0), InsertResult::Inserted);
            let (h_drop, out_drop) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h_app + 1, tx0.digest()).await;
            assert_eq!(out_drop, Outcome::Dropped);
            assert!(h_drop > h_app);

            // Settle a subsequent transfer so alice_c's live BlockStream is guaranteed to have
            // processed the Dropped block before checking client state.
            let tx1 = alice_c
                .submit_until_applied(bob, 1, 50, Duration::from_secs(10), Duration::from_secs(15))
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx1);
            assert!(alice_c.is_applied(&tx0));

            let h_final = highest_common_height(&refs).await + 1;
            wait_executed_height(&context, &refs, h_final).await;
            let mut applied_count = 0usize;
            let mut dropped_count = 0usize;
            for h in 1..=h_final {
                let blk = nodes[0].chain.block_at(Height::new(h)).await.unwrap();
                for &(_, d, out) in blk
                    .inner()
                    .settled()
                    .expect("store-enabled executed block retains settled")
                {
                    if d == tx0.digest() {
                        match out {
                            Outcome::Applied => applied_count += 1,
                            Outcome::Dropped => dropped_count += 1,
                            Outcome::Rejected => panic!("unexpected Rejected for valid tx0"),
                        }
                    }
                }
            }
            assert_eq!((applied_count, dropped_count), (1, 1));

            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            allowed.entry(alice).or_default().insert(tx0.digest());
            allowed.entry(alice).or_default().insert(tx1.digest());
            assert_honest_convergence(
                &refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 850,
                            nonce: 2,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 150,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
        });
    });
}

#[test]
fn e2e_windowed_nonce_out_of_order_beyond_window_and_replay() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 0)];

        deterministic::Runner::timed(Duration::from_secs(180)).start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_win",
                        "r1",
                        28_600 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_win",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                None,
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            // 1. Order nonce 1 in an earlier block than nonce 0: both must settle Applied.
            let tx1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 100,
            };
            let sub1 = alice_c.build_submission(tx1, Participant::new(0)).unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(0), sub1).await.unwrap(),
                Ok(())
            );
            let (h1, out1) =
                wait_block_tx_outcome(&context, &nodes[0].chain, 1, tx1.digest()).await;
            assert_eq!(
                out1,
                Outcome::Applied,
                "in-window nonce 1 before nonce 0 must settle Applied"
            );

            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 50,
            };
            let sub0 = alice_c.build_submission(tx0, Participant::new(1)).unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(1), sub0).await.unwrap(),
                Ok(())
            );
            let (h0, out0) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h1 + 1, tx0.digest()).await;
            assert_eq!(
                out0,
                Outcome::Applied,
                "base nonce 0 after nonce 1 must settle Applied"
            );
            assert!(h0 > h1);

            // 2. Nonce beyond window (base=2, 2 + 65 = 67) settles Dropped and leaves state
            // unchanged.
            let tx_far = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 67,
                to: bob,
                amount: 25,
            };
            let sub_far = alice_c
                .build_submission(tx_far, Participant::new(2))
                .unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(2), sub_far).await.unwrap(),
                Ok(())
            );
            let (h_far, out_far) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h0 + 1, tx_far.digest()).await;
            assert_eq!(
                out_far,
                Outcome::Dropped,
                "beyond-window nonce 67 must settle Dropped"
            );

            // 3. In-window nonce 4 applies, then replaying nonce 4 while base is 2 settles
            // Dropped.
            let tx4 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 4,
                to: bob,
                amount: 30,
            };
            let sub4 = alice_c.build_submission(tx4, Participant::new(3)).unwrap();
            assert_eq!(
                alice_c
                    .submit(Participant::new(3), sub4.clone())
                    .await
                    .unwrap(),
                Ok(())
            );
            let (h4, out4) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h_far + 1, tx4.digest()).await;
            assert_eq!(
                out4,
                Outcome::Applied,
                "in-window nonce 4 must settle Applied"
            );

            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            wait_executed_height(&context, &refs, h4 + 1).await;
            assert_eq!(nodes[4].pool.insert(sub4), InsertResult::Inserted);
            let (h4_dup, out4_dup) =
                wait_block_tx_outcome(&context, &nodes[0].chain, h4 + 1, tx4.digest()).await;
            assert_eq!(
                out4_dup,
                Outcome::Dropped,
                "replay of in-window nonce 4 must settle Dropped"
            );
            assert!(h4_dup > h4);

            // Verify all honest validators converge to balance=820, base=2, bitmap=bit 1 (nonce 4),
            // and a store-less Account query confirms nonce 4 while established_nonce stays 2.
            let h_final = highest_common_height(&refs).await + 1;
            wait_executed_height(&context, &refs, h_final).await;
            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            for tx in [tx1, tx0, tx_far, tx4] {
                allowed.entry(alice).or_default().insert(tx.digest());
            }
            assert_honest_convergence(
                &refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 820,
                            nonce: 2,
                            bitmap: 1u64 << 1,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 180,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
            assert_eq!(alice_c.query_account().await, Some(2));
            assert!(alice_c.is_applied(&tx4));
        });
    });
}

// End-to-end test: submitting a batch of consecutive-nonce transfers from one account in a single
// Request::SubmitBatch frame admits all transfers and settles every one Applied across all
// validators.
#[test]
fn e2e_submit_batch_consecutive_nonces_all_apply() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 0)];

        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(141)
                .with_timeout(Some(Duration::from_secs(90))),
        );
        runner.start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_batch",
                        "r1",
                        27_000 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        Some(store.clone()),
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }

            let txs: Vec<Transaction> = (0u64..4)
                .map(|nonce| Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce,
                    to: bob,
                    amount: (nonce + 1) * 10,
                })
                .collect();
            let subs: Vec<Submission> = txs
                .iter()
                .map(|&tx| alice_c.build_submission(tx, Participant::new(0)).unwrap())
                .collect();
            let target = Participant::new(0);
            let res = alice_c.submit_batch(target, subs).await.unwrap();
            assert_eq!(res, vec![Ok(()), Ok(()), Ok(()), Ok(())]);

            let mut max_h = 1u64;
            for tx in &txs {
                let (h, out) =
                    wait_block_tx_outcome(&context, &nodes[0].chain, 1, tx.digest()).await;
                assert_eq!(
                    out,
                    Outcome::Applied,
                    "batched transfer nonce {} must settle Applied",
                    tx.nonce
                );
                max_h = max_h.max(h);
            }

            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_final = highest_common_height(&refs).await.max(max_h) + 1;
            wait_executed_height(&context, &refs, h_final).await;
            let mut allowed: HashMap<Account, HashSet<Sha256Digest>> =
                HashMap::from([(alice, HashSet::new()), (bob, HashSet::new())]);
            for tx in &txs {
                allowed.entry(alice).or_default().insert(tx.digest());
            }
            assert_honest_convergence(
                &refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 900,
                            nonce: 4,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 100,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                ],
                &allowed,
            )
            .await;
            assert_eq!(alice_c.query_account().await, Some(4));
            for tx in &txs {
                assert!(alice_c.is_applied(tx));
            }
        });
    });
}

/// Asserts that mixed store-enabled (full) and store-less (compact) validators agree on every
/// executed state target, input digest, leader, and account state across heights 1..=up_to,
/// while preserving each group's storage form.
async fn assert_mixed_convergence(
    full_nodes: &[&Validator<deterministic::Context>],
    compact_nodes: &[&Validator<deterministic::Context>],
    up_to: u64,
    expected_accounts: &[(Account, AccountState)],
) {
    for h in 1..=up_to {
        let hh = Height::new(h);
        let full_base = full_nodes[0]
            .chain
            .block_at(hh)
            .await
            .expect("base full validator has executed block");
        assert!(
            full_base.inner().transfers.is_some(),
            "full validator must retain transfer lists at height {h}"
        );
        for node in &full_nodes[1..] {
            let got = node
                .chain
                .block_at(hh)
                .await
                .expect("peer full validator has executed block");
            assert_eq!(
                got.digest(),
                full_base.digest(),
                "full digest diverged at height {h}"
            );
            assert_eq!(
                got.inner(),
                full_base.inner(),
                "full block diverged at height {h}"
            );
        }

        let compact_base = compact_nodes[0]
            .chain
            .block_at(hh)
            .await
            .expect("base compact validator has executed block");
        assert!(
            compact_base.inner().transfers.is_none(),
            "compact validator must omit transfer lists at height {h}"
        );
        assert_eq!(
            compact_base.inner().height,
            full_base.inner().height,
            "height diverged at height {h}"
        );
        assert_eq!(
            compact_base.inner().input,
            full_base.inner().input,
            "input digest diverged at height {h}"
        );
        assert_eq!(
            compact_base.inner().leader,
            full_base.inner().leader,
            "leader diverged at height {h}"
        );
        assert_eq!(
            compact_base.inner().state,
            full_base.inner().state,
            "state target diverged between full and compact validators at height {h}"
        );
        assert_ne!(
            compact_base.digest(),
            full_base.digest(),
            "compact and full encoded blocks must remain distinguishable at height {h}"
        );
        for node in &compact_nodes[1..] {
            let got = node
                .chain
                .block_at(hh)
                .await
                .expect("peer compact validator has executed block");
            assert_eq!(
                got.digest(),
                compact_base.digest(),
                "compact digest diverged at height {h}"
            );
            assert_eq!(
                got.inner(),
                compact_base.inner(),
                "compact block diverged at height {h}"
            );
        }
    }

    for node in full_nodes.iter().chain(compact_nodes.iter()) {
        for &(account, expected) in expected_accounts {
            let got = node.databases.read_account(account).await;
            assert_eq!(
                got, expected,
                "account state diverged across full and compact validators"
            );
        }
    }
}

/// Waits until the specified store-enabled validator indices have published through up_to,
/// verifies every signed block they stored, and confirms compact validators wrote nothing.
async fn wait_and_verify_partial_store_range(
    context: &deterministic::Context,
    store: &MemoryStore,
    keys: &CommitteeKeys,
    full_indices: &[usize],
    compact_indices: &[usize],
    up_to: u64,
) {
    loop {
        let mut all_ready = true;
        for &i in full_indices {
            let p = Participant::new(i as u32);
            let start = Bytes::copy_from_slice(&encode_key(p, Height::new(1)));
            let end = Bytes::copy_from_slice(&encode_key(p, Height::new(u64::MAX)));
            let top = store.last(start, end).await.unwrap();
            let expected_key = encode_key(p, Height::new(up_to));
            if top.is_none_or(|(k, _)| k.as_ref() < expected_key.as_slice()) {
                all_ready = false;
                break;
            }
        }
        if all_ready {
            break;
        }
        context.sleep(Duration::from_millis(25)).await;
    }

    for &i in full_indices {
        let p = Participant::new(i as u32);
        for h in 1..=up_to {
            let raw_key = encode_key(p, Height::new(h));
            let val = store
                .get(&raw_key)
                .unwrap_or_else(|| panic!("validator {i} missing stored record at height {h}"));
            let signed = SignedBlock::decode_cfg(val, &MAX_TXS).unwrap_or_else(|err| {
                panic!("validator {i} height {h} failed SignedBlock decode: {err}")
            });
            assert_eq!(signed.block.height, Height::new(h));
            assert!(signed.verify(&keys.participants[i]));
        }
    }

    for &i in compact_indices {
        let p = Participant::new(i as u32);
        let start = Bytes::copy_from_slice(&encode_key(p, Height::new(1)));
        let end = Bytes::copy_from_slice(&encode_key(p, Height::new(u64::MAX)));
        assert!(
            store.last(start, end).await.unwrap().is_none(),
            "compact validator {i} must not publish to store"
        );
    }
}

// Mixed committee: half the validators run with a store (full executed blocks + publisher) and
// half without a store (compact executed blocks). All validators stay in agreement on consensus,
// state targets, and account states while store-enabled validators still publish full blocks.
#[test]
fn e2e_mixed_store_and_compact_validators_agree_and_publish() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let carol_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let carol = Account::from_public_key(&carol_sk.public_key());
        let genesis = vec![(alice, 1000), (bob, 100)];

        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(163)
                .with_timeout(Some(Duration::from_secs(120))),
        );
        runner.start(move |context| async move {
            let store = MemoryStore::new();
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                let node_store = (i < 3).then(|| store.clone());
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        "e2e_mix",
                        "r1",
                        28_700 + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        node_store,
                    )
                    .await,
                );
            }
            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_mix",
                alice_sk,
                vals.clone(),
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            let (carol_c, _ch) = spawn_client(
                &context,
                "carol_mix",
                carol_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6
                || alice_c.choose_epoch() != Some(Epoch::zero())
                || carol_c.connected_count() < 6
                || carol_c.choose_epoch() != Some(Epoch::zero())
            {
                context.sleep(Duration::from_millis(10)).await;
            }

            // Applied transfer, overdraw (Dropped), forged tag (Rejected), and chained spend.
            let tx_a0 = alice_c
                .submit_until_applied(
                    bob,
                    0,
                    120,
                    Duration::from_secs(12),
                    Duration::from_secs(15),
                )
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx_a0);

            let tx_over = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 5000,
            };
            let sub_over = alice_c
                .build_submission(tx_over, Participant::new(3))
                .unwrap();
            assert_eq!(
                alice_c.submit(Participant::new(3), sub_over).await.unwrap(),
                Ok(())
            );
            let (_, out_over) =
                wait_block_tx_outcome(&context, &nodes[0].chain, 1, tx_over.digest()).await;
            assert_eq!(out_over, Outcome::Dropped);

            let tx_forged = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 9,
                to: bob,
                amount: 5,
            };
            let mut zero_tags = Tags::new(TAG_BITS);
            for _ in 0..6 {
                zero_tags.push(&Tag::zero());
            }
            assert_eq!(
                nodes[4].pool.insert(Submission {
                    transaction: tx_forged,
                    tags: zero_tags,
                }),
                InsertResult::Inserted
            );
            let (_, out_forged) =
                wait_block_tx_outcome(&context, &nodes[0].chain, 1, tx_forged.digest()).await;
            assert_eq!(out_forged, Outcome::Rejected);

            let tx_a1 = alice_c
                .submit_until_applied(
                    carol,
                    1,
                    80,
                    Duration::from_secs(12),
                    Duration::from_secs(15),
                )
                .await
                .unwrap();
            assert_stream_confirmed(&alice_c, &tx_a1);

            let tx_c0 = carol_c
                .submit_until_applied(bob, 0, 30, Duration::from_secs(12), Duration::from_secs(15))
                .await
                .unwrap();
            assert_stream_confirmed(&carol_c, &tx_c0);

            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_final = highest_common_height(&refs).await + 1;
            wait_executed_height(&context, &refs, h_final).await;

            let full_refs: Vec<&Validator<deterministic::Context>> = nodes[..3].iter().collect();
            let compact_refs: Vec<&Validator<deterministic::Context>> = nodes[3..].iter().collect();
            assert_mixed_convergence(
                &full_refs,
                &compact_refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: 800,
                            nonce: 2,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: 250,
                            nonce: 0,
                            bitmap: 0,
                        },
                    ),
                    (
                        carol,
                        AccountState {
                            balance: 50,
                            nonce: 1,
                            bitmap: 0,
                        },
                    ),
                ],
            )
            .await;

            // Verify store-enabled validators published full records and compact ones wrote none.
            wait_and_verify_partial_store_range(
                &context,
                &store,
                &keys,
                &[0, 1, 2],
                &[3, 4, 5],
                h_final,
            )
            .await;

            let mut stream = BlockStream::new(
                store.clone(),
                context.child("verify_stream"),
                keys.participants.clone(),
                MAX_TXS,
                Some(1),
                StreamConfig::default(),
            );
            let mut seen = HashMap::new();
            for h in 1..=h_final {
                let blk = stream.next().await.expect("block stream stays open");
                assert_eq!(blk.height, Height::new(h));
                for (tx, applied) in blk.transactions {
                    seen.insert(tx.digest(), applied);
                }
            }
            assert_eq!(seen.get(&tx_a0.digest()), Some(&true));
            assert_eq!(seen.get(&tx_a1.digest()), Some(&true));
            assert_eq!(seen.get(&tx_c0.digest()), Some(&true));
            assert_eq!(seen.get(&tx_over.digest()), Some(&false));
            assert!(!seen.contains_key(&tx_forged.digest()));
        });
    });
}

// Deterministic unclean recovery for store-less (compact) validators: exercises height 1 after
// genesis, mid-load single-validator restarts with empty RAM cache recovering non-empty parent
// blocks from marshal against never-restarted peers, and full-committee unclean crash cuts via
// start_and_recover.
#[test]
fn e2e_compact_validator_unclean_recovery_matches_peers() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let bob_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_public_key(&bob_sk.public_key());
        let genesis = vec![(alice, 10_000), (bob, 5_000)];
        let store = MemoryStore::new();

        // Phase 1: run mixed committee (v0..v2 full, v3..v5 compact), verify height 1 after
        // genesis, stop and restart v5 and v4 mid-load while never-restarted peers keep advancing,
        // then crash the whole committee uncleanly mid-load via start_and_recover.
        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(173)
                .with_timeout(Some(Duration::from_secs(180))),
        );
        let ((h_after_w2, wave3_start, wave3_end, wave2_bob_end), checkpoint1) = {
            let signers = keys.signers.clone();
            let participants = keys.participants.clone();
            let alice_sk1 = alice_sk.clone();
            let bob_sk1 = bob_sk;
            let genesis1 = genesis.clone();
            let store1 = store.clone();
            runner.start_and_recover(move |context| async move {
                let k = CommitteeKeys {
                    signers,
                    participants,
                };
                let (_net, oracle) = setup_p2p(&context, &k.participants, None, TAG_BITS).await;
                let mut nodes = Vec::new();
                for i in 0..6usize {
                    let node_store = (i < 3).then(|| store1.clone());
                    nodes.push(
                        spawn_node(
                            &context,
                            &oracle,
                            &k,
                            i,
                            "e2e_cmp_re",
                            "r1",
                            28_800 + i as u16,
                            Binding::None,
                            TAG_BITS,
                            NZU64!(100),
                            &genesis1,
                            None,
                            node_store,
                        )
                        .await,
                    );
                }

                // Confirm height 1 (first block after genesis) executes identically on full and
                // compact validators before any restart.
                let init_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                wait_executed_height(&context, &init_refs, 1).await;
                let h1_full = nodes[0].chain.block_at(Height::new(1)).await.unwrap();
                for node in &nodes[3..] {
                    let h1_cmp = node.chain.block_at(Height::new(1)).await.unwrap();
                    assert!(h1_cmp.inner().transfers.is_none());
                    assert_eq!(h1_cmp.inner().state, h1_full.inner().state);
                }

                let vals = client_validators(&k, &nodes, &HashMap::new());
                let (alice_c, _ah) = spawn_client(
                    &context,
                    "alice_p1",
                    alice_sk1,
                    vals.clone(),
                    Binding::None,
                    TAG_BITS,
                    Some(store1.clone()),
                );
                let (bob_c, _bh) = spawn_client(
                    &context,
                    "bob_p1",
                    bob_sk1,
                    vals,
                    Binding::None,
                    TAG_BITS,
                    Some(store1.clone()),
                );
                while alice_c.connected_count() < 6
                    || alice_c.choose_epoch() != Some(Epoch::zero())
                    || bob_c.connected_count() < 6
                    || bob_c.choose_epoch() != Some(Epoch::zero())
                {
                    context.sleep(Duration::from_millis(10)).await;
                }

                let mut next_alice_nonce = 0u64;
                let mut next_bob_nonce = 0u64;

                // Wave 1: place one transfer in every validator's pool so consecutive blocks carry
                // pending transfers, wait until v5 executes two consecutive non-empty blocks (so
                // both the durable previous height and the current tip are non-empty), and stop v5.
                let wave1_start = next_alice_nonce;
                for target in 0..6u32 {
                    let tx = Transaction {
                        account: alice,
                        epoch: Epoch::zero(),
                        nonce: next_alice_nonce,
                        to: bob,
                        amount: 10,
                    };
                    next_alice_nonce += 1;
                    let sub = alice_c
                        .build_submission(tx, Participant::new(target))
                        .unwrap();
                    assert_eq!(
                        alice_c
                            .submit(Participant::new(target), sub)
                            .await
                            .unwrap(),
                        Ok(())
                    );
                }

                let mut scan_h = nodes[5].pool.processed_height().get().max(1);
                let mut streak = 0u32;
                loop {
                    if nodes[5].chain.block_at(Height::new(scan_h)).await.is_some() {
                        let mblk = nodes[5]
                            .marshal
                            .get_block(Height::new(scan_h))
                            .await
                            .expect("executed height must exist in marshal");
                        if !mblk.inner().transactions().is_empty() {
                            streak += 1;
                            if streak >= 2 {
                                break;
                            }
                        } else {
                            streak = 0;
                        }
                        scan_h += 1;
                    } else {
                        context.sleep(Duration::from_millis(1)).await;
                    }
                }

                let v5 = nodes.pop().unwrap();
                v5.stop().await;

                // Let never-restarted peers v0..v4 advance while v5 is down.
                let five: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let target_while_down = highest_common_height(&five).await + 4;
                wait_executed_height(&context, &five, target_while_down).await;

                // Restart v5 with an empty RAM cache and assert its persisted tip block is
                // non-empty so executing resumed_h + 1 must recover pending transfers from marshal.
                let v5_re = spawn_node(
                    &context,
                    &oracle,
                    &k,
                    5,
                    "e2e_cmp_re",
                    "r2",
                    28_855,
                    Binding::None,
                    TAG_BITS,
                    NZU64!(100),
                    &genesis1,
                    None,
                    None,
                )
                .await;
                let v5_resumed = v5_re.pool.processed_height();
                assert!(v5_resumed >= Height::new(scan_h - 1));
                let v5_tip = v5_re
                    .chain
                    .block_at(v5_resumed)
                    .await
                    .expect("restarted v5 must have persisted tip");
                assert!(v5_tip.inner().transfers.is_none());
                let v5_parent = v5_re
                    .marshal
                    .get_block(v5_resumed)
                    .await
                    .expect("restarted v5 marshal must retain tip input block");
                assert!(
                    !v5_parent.inner().transactions().is_empty(),
                    "v5 resumed at height {v5_resumed} with empty parent; expected non-empty marshal recovery"
                );
                nodes.push(v5_re);
                alice_c.set_validator_address(Participant::new(5), nodes[5].session_addr);
                bob_c.set_validator_address(Participant::new(5), nodes[5].session_addr);
                while alice_c.connected_count() < 6 || bob_c.connected_count() < 6 {
                    context.sleep(Duration::from_millis(10)).await;
                }

                // Wait for v5 to catch up and ensure every Wave 1 nonce (including any dropped from
                // v5's in-memory pool on stop) settles Applied, then verify convergence.
                let all_refs_w1: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let h_w1_catchup = highest_common_height(&all_refs_w1).await + 2;
                wait_executed_height(&context, &all_refs_w1, h_w1_catchup).await;
                let _ = alice_c.query_account().await;
                for nonce in wave1_start..next_alice_nonce {
                    if !alice_c.is_nonce_consumed(nonce) {
                        let _ = alice_c
                            .submit_until_applied(
                                bob,
                                nonce,
                                10,
                                Duration::from_secs(10),
                                Duration::from_secs(20),
                            )
                            .await
                            .unwrap();
                    }
                }
                let all_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let h1 = highest_common_height(&all_refs).await + 1;
                wait_executed_height(&context, &all_refs, h1).await;
                let full_refs: Vec<&Validator<deterministic::Context>> = nodes[..3].iter().collect();
                let compact_refs: Vec<&Validator<deterministic::Context>> =
                    nodes[3..].iter().collect();
                assert_mixed_convergence(
                    &full_refs,
                    &compact_refs,
                    h1,
                    &[
                        (
                            alice,
                            AccountState {
                                balance: 10_000 - next_alice_nonce * 10,
                                nonce: next_alice_nonce,
                                bitmap: 0,
                            },
                        ),
                        (
                            bob,
                            AccountState {
                                balance: 5_000 + next_alice_nonce * 10,
                                nonce: 0,
                                bitmap: 0,
                            },
                        ),
                    ],
                )
                .await;

                // Wave 2: submit one Bob transfer to every validator, wait for two consecutive
                // non-empty blocks on v4, stop v4, advance peers, restart v4, and verify.
                let wave2_start = next_bob_nonce;
                for target in 0..6u32 {
                    let tx_b = Transaction {
                        account: bob,
                        epoch: Epoch::zero(),
                        nonce: next_bob_nonce,
                        to: alice,
                        amount: 5,
                    };
                    next_bob_nonce += 1;
                    let sub_b = bob_c
                        .build_submission(tx_b, Participant::new(target))
                        .unwrap();
                    assert_eq!(
                        bob_c.submit(Participant::new(target), sub_b).await.unwrap(),
                        Ok(())
                    );
                }
                let mut scan_h4 = nodes[4].pool.processed_height().get().max(h1);
                let mut streak4 = 0u32;
                loop {
                    if nodes[4].chain.block_at(Height::new(scan_h4)).await.is_some() {
                        let mblk = nodes[4]
                            .marshal
                            .get_block(Height::new(scan_h4))
                            .await
                            .expect("executed height must exist in marshal");
                        if !mblk.inner().transactions().is_empty() {
                            streak4 += 1;
                            if streak4 >= 2 {
                                break;
                            }
                        } else {
                            streak4 = 0;
                        }
                        scan_h4 += 1;
                    } else {
                        context.sleep(Duration::from_millis(1)).await;
                    }
                }
                let v4 = nodes.remove(4);
                v4.stop().await;
                let other_five: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let target_v4_down = highest_common_height(&other_five).await + 3;
                wait_executed_height(&context, &other_five, target_v4_down).await;

                let v4_re = spawn_node(
                    &context,
                    &oracle,
                    &k,
                    4,
                    "e2e_cmp_re",
                    "r2",
                    28_854,
                    Binding::None,
                    TAG_BITS,
                    NZU64!(100),
                    &genesis1,
                    None,
                    None,
                )
                .await;
                let v4_resumed = v4_re.pool.processed_height();
                assert!(v4_resumed >= Height::new(scan_h4 - 1));
                let v4_parent = v4_re
                    .marshal
                    .get_block(v4_resumed)
                    .await
                    .expect("restarted v4 marshal must retain tip input block");
                assert!(
                    !v4_parent.inner().transactions().is_empty(),
                    "v4 resumed at height {v4_resumed} with empty parent; expected non-empty marshal recovery"
                );
                nodes.insert(4, v4_re);
                alice_c.set_validator_address(Participant::new(4), nodes[4].session_addr);
                bob_c.set_validator_address(Participant::new(4), nodes[4].session_addr);
                while alice_c.connected_count() < 6 || bob_c.connected_count() < 6 {
                    context.sleep(Duration::from_millis(10)).await;
                }

                let all_refs_w2: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let h_w2_catchup = highest_common_height(&all_refs_w2).await + 2;
                wait_executed_height(&context, &all_refs_w2, h_w2_catchup).await;
                let _ = bob_c.query_account().await;
                for nonce in wave2_start..next_bob_nonce {
                    if !bob_c.is_nonce_consumed(nonce) {
                        let _ = bob_c
                            .submit_until_applied(
                                alice,
                                nonce,
                                5,
                                Duration::from_secs(10),
                                Duration::from_secs(20),
                            )
                            .await
                            .unwrap();
                    }
                }
                let all_refs2: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
                let h2 = highest_common_height(&all_refs2).await + 1;
                wait_executed_height(&context, &all_refs2, h2).await;

                // Wave 3: submit one transfer per validator and crash the entire committee
                // uncleanly once v3 executes two consecutive non-empty blocks so its persisted
                // tip (whether at scan_crash or rolled back to scan_crash - 1) is non-empty.
                let wave3_start = next_alice_nonce;
                for target in 0..6u32 {
                    let tx = Transaction {
                        account: alice,
                        epoch: Epoch::zero(),
                        nonce: next_alice_nonce,
                        to: bob,
                        amount: 10,
                    };
                    next_alice_nonce += 1;
                    let sub = alice_c
                        .build_submission(tx, Participant::new(target))
                        .unwrap();
                    assert_eq!(
                        alice_c
                            .submit(Participant::new(target), sub)
                            .await
                            .unwrap(),
                        Ok(())
                    );
                }
                let mut scan_crash = nodes[3].pool.processed_height().get().max(h2);
                let mut streak_crash = 0u32;
                loop {
                    if nodes[3]
                        .chain
                        .block_at(Height::new(scan_crash))
                        .await
                        .is_some()
                    {
                        let mblk = nodes[3]
                            .marshal
                            .get_block(Height::new(scan_crash))
                            .await
                            .expect("executed height must exist in marshal");
                        if !mblk.inner().transactions().is_empty() {
                            streak_crash += 1;
                            if streak_crash >= 2 {
                                break;
                            }
                        } else {
                            streak_crash = 0;
                        }
                        scan_crash += 1;
                    } else {
                        context.sleep(Duration::from_millis(1)).await;
                    }
                }
                // Unclean crash: return from start_and_recover without stopping validators.
                (h2, wave3_start, next_alice_nonce, next_bob_nonce)
            })
        };

        // Phase 2: recover the full committee after the unclean crash, verify at least one compact
        // validator recovered on a non-empty parent, finish Wave 3 plus one post-recovery
        // transfer, and verify all 6 validators converge identically.
        deterministic::Runner::from(checkpoint1).start(move |context| async move {
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            let mut compact_recovered_non_empty = false;
            for i in 0..6usize {
                let node_store = (i < 3).then(|| store.clone());
                let node = spawn_node(
                    &context,
                    &oracle,
                    &keys,
                    i,
                    "e2e_cmp_re",
                    "all2",
                    28_900 + i as u16,
                    Binding::None,
                    TAG_BITS,
                    NZU64!(100),
                    &genesis,
                    None,
                    node_store,
                )
                .await;
                let resumed = node.pool.processed_height();
                assert!(
                    resumed >= Height::new(h_after_w2),
                    "restarted validator {i} fell behind synced height {h_after_w2} (got {resumed})"
                );
                if i >= 3 {
                    let tip = node.chain.block_at(resumed).await.unwrap();
                    assert!(tip.inner().transfers.is_none());
                    let mblk = node
                        .marshal
                        .get_block(resumed)
                        .await
                        .expect("restarted compact validator marshal must retain resumed tip");
                    if !mblk.inner().transactions().is_empty() {
                        compact_recovered_non_empty = true;
                    }
                }
                nodes.push(node);
            }
            assert!(
                compact_recovered_non_empty,
                "expected at least one compact validator to recover from a non-empty parent block after unclean crash"
            );

            // Advance two heights so any pre-crash pending Wave 3 block settles before we query.
            let all_refs_pre: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_settled = highest_common_height(&all_refs_pre).await + 2;
            wait_executed_height(&context, &all_refs_pre, h_settled).await;

            let vals = client_validators(&keys, &nodes, &HashMap::new());
            let (alice_c, _ah) = spawn_client(
                &context,
                "alice_p2",
                alice_sk,
                vals,
                Binding::None,
                TAG_BITS,
                Some(store.clone()),
            );
            while alice_c.connected_count() < 6 || alice_c.choose_epoch() != Some(Epoch::zero()) {
                context.sleep(Duration::from_millis(10)).await;
            }
            let _ = alice_c.query_account().await;

            // Re-submit any Wave 3 nonces that were still only in crashed pools, then submit one
            // fresh transfer after recovery so post-recovery blocks settle new state.
            let final_alice_nonces = wave3_end + 1;
            for nonce in wave3_start..final_alice_nonces {
                if !alice_c.is_nonce_consumed(nonce) {
                    let _ = alice_c
                        .submit_until_applied(
                            bob,
                            nonce,
                            10,
                            Duration::from_secs(10),
                            Duration::from_secs(20),
                        )
                        .await
                        .unwrap();
                }
            }

            let all_refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            let h_final = highest_common_height(&all_refs).await + 2;
            wait_executed_height(&context, &all_refs, h_final).await;

            let full_refs: Vec<&Validator<deterministic::Context>> = nodes[..3].iter().collect();
            let compact_refs: Vec<&Validator<deterministic::Context>> = nodes[3..].iter().collect();
            let alice_balance = 10_000 - final_alice_nonces * 10 + wave2_bob_end * 5;
            let bob_balance = 5_000 + final_alice_nonces * 10 - wave2_bob_end * 5;
            assert_mixed_convergence(
                &full_refs,
                &compact_refs,
                h_final,
                &[
                    (
                        alice,
                        AccountState {
                            balance: alice_balance,
                            nonce: final_alice_nonces,
                            bitmap: 0,
                        },
                    ),
                    (
                        bob,
                        AccountState {
                            balance: bob_balance,
                            nonce: wave2_bob_end,
                            bitmap: 0,
                        },
                    ),
                ],
            )
            .await;

            wait_and_verify_partial_store_range(
                &context,
                &store,
                &keys,
                &[0, 1, 2],
                &[3, 4, 5],
                h_final,
            )
            .await;
        });
    });
}

/// Runs a 6-validator committee until the applied cursor is guaranteed above genesis with
/// `initial_store`, stops validator 5, and reopens validator 5's partition with the opposite
/// store setting.
fn run_store_switch_case(prefix: &'static str, base_port: u16, initial_store: bool) {
    run_with_stack(move || {
        let mut rng = test_rng();
        let keys = CommitteeKeys::generate(6, &mut rng);
        let alice = Account::from_bytes([1u8; 32]);
        let genesis = vec![(alice, 100)];
        let store = MemoryStore::new();

        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(181)
                .with_timeout(Some(Duration::from_secs(60))),
        );
        runner.start(move |context| async move {
            let (_net, oracle) = setup_p2p(&context, &keys.participants, None, TAG_BITS).await;
            let mut nodes = Vec::new();
            for i in 0..6usize {
                let node_store = initial_store.then(|| store.clone());
                nodes.push(
                    spawn_node(
                        &context,
                        &oracle,
                        &keys,
                        i,
                        prefix,
                        "r1",
                        base_port + i as u16,
                        Binding::None,
                        TAG_BITS,
                        NZU64!(100),
                        &genesis,
                        None,
                        node_store,
                    )
                    .await,
                );
            }
            let refs: Vec<&Validator<deterministic::Context>> = nodes.iter().collect();
            // Execution can run at most DEFAULT_MAX_PENDING_ACKS ahead of the applied cursor, so
            // waiting for DEFAULT_MAX_PENDING_ACKS + 2 guarantees a durable non-genesis cursor.
            wait_executed_height(&context, &refs, DEFAULT_MAX_PENDING_ACKS as u64 + 2).await;

            let v5 = nodes.pop().unwrap();
            v5.stop().await;

            let flipped_store = (!initial_store).then(|| store.clone());
            let _ = spawn_node(
                &context,
                &oracle,
                &keys,
                5,
                prefix,
                "r2",
                base_port + 50,
                Binding::None,
                TAG_BITS,
                NZU64!(100),
                &genesis,
                None,
                flipped_store,
            )
            .await;
        });
    });
}

#[test]
#[should_panic(expected = "store presence changed on existing storage")]
fn e2e_restart_rejects_store_removal() {
    run_store_switch_case("e2e_sw_rm", 29_100, true);
}

#[test]
#[should_panic(expected = "store presence changed on existing storage")]
fn e2e_restart_rejects_store_addition() {
    run_store_switch_case("e2e_sw_add", 29_200, false);
}

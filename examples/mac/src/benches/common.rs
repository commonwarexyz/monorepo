use commonware_bench::Inputs;
use commonware_consensus::{
    marshal::coding::types::coding_config_for_participants,
    simplex::types::{Context as SimplexContext, Notarization, Proposal, Subject},
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{
    Digest as _, Digestible as _, Signer as _,
    certificate::Scheme as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    sha256::Digest as Sha256Digest,
};
use commonware_mac::{
    CONSENSUS_NAMESPACE,
    checker::{CheckEntry, Checker, Config as CheckerConfig, Mailbox as CheckerMailbox},
    report::Report,
    scheme::{Reports, Scheme},
    tag::{Binding, LOG2_TRANSACTIONS, SECURITY_BITS, Tag, TagKey, Tags, tag_bits},
    types::{
        Account, Block, BlockCommitment, ConsensusScheme, Submission, Transaction, ValidatorKey,
    },
};
use commonware_math::algebra::Random as _;
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef, tokio as rt_tokio,
};
use commonware_utils::{
    Faults as _, N5f1, NZU16, NZUsize, Participant,
    channel::{fallible::OneshotExt as _, oneshot},
    non_empty,
    ordered::{BiMap, Set},
};
use rand::{SeedableRng as _, rngs::StdRng};
use std::{
    future::Future,
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::JoinHandle,
};

pub const VALIDATORS: usize = 50;
pub const BENCH_THREADS: usize = 4;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub struct BenchCase {
    pub txs: usize,
    pub senders: usize,
    pub pool_entries: usize,
    pub threads: usize,
}

/// Returns benchmark input cases sized from [`Report::MAX_ENTRIES`].
pub fn cases() -> &'static [BenchCase] {
    match Inputs::current() {
        Inputs::Smoke => &[BenchCase {
            txs: 256,
            senders: 64,
            pool_entries: 768,
            threads: 2,
        }],
        Inputs::Standard | Inputs::Full => &[
            BenchCase {
                txs: Report::MAX_ENTRIES / 4,
                senders: 16_000,
                pool_entries: Report::MAX_ENTRIES * 3,
                threads: BENCH_THREADS,
            },
            BenchCase {
                txs: Report::MAX_ENTRIES,
                senders: 16_000,
                pool_entries: Report::MAX_ENTRIES * 12,
                threads: BENCH_THREADS,
            },
        ],
    }
}

pub fn fleet_tag_bits() -> u32 {
    tag_bits(
        VALIDATORS as u32,
        SECURITY_BITS,
        LOG2_TRANSACTIONS,
        Binding::None,
    )
    .expect("50 validators must derive tag bits")
}

pub fn make_strategy(threads: usize) -> Rayon {
    Rayon::new(ThreadPoolBuilder::new(NZUsize!(threads))).expect("rayon pool init")
}

pub struct Committee {
    pub participants: Set<ValidatorKey>,
    pub schemes: Vec<ConsensusScheme>,
    pub verifier: ConsensusScheme,
    pub tag_bits: u32,
}

static COMMITTEE: OnceLock<Committee> = OnceLock::new();

pub fn committee() -> &'static Committee {
    COMMITTEE.get_or_init(|| {
        let mut rng = StdRng::seed_from_u64(0x5EED_CAFE);
        let mut pairs: Vec<(ValidatorKey, MlDsaPrivateKey<MlDsa65>)> = (0..VALIDATORS)
            .map(|_| {
                let sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
                (sk.public_key(), sk)
            })
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let keys: Vec<ValidatorKey> = pairs.iter().map(|(pk, _)| pk.clone()).collect();
        let participants: Set<ValidatorKey> = keys.clone().try_into().expect("unique keys");
        let bimap: BiMap<ValidatorKey, ValidatorKey> = keys
            .iter()
            .map(|pk| (pk.clone(), pk.clone()))
            .collect::<Vec<_>>()
            .try_into()
            .expect("unique bimap");
        let schemes: Vec<ConsensusScheme> = pairs
            .into_iter()
            .map(|(_, sk)| {
                Scheme::signer(CONSENSUS_NAMESPACE, bimap.clone(), sk, Reports::default())
                    .expect("signer in committee")
            })
            .collect();
        let verifier = Scheme::verifier(CONSENSUS_NAMESPACE, bimap);
        Committee {
            participants,
            schemes,
            verifier,
            tag_bits: fleet_tag_bits(),
        }
    })
}

pub fn make_accounts(count: usize) -> Vec<Account> {
    (0..count)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            bytes[8..16]
                .copy_from_slice(&(i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
            Account::from_bytes(bytes)
        })
        .collect()
}

pub fn dummy_commitment(block_digest: Sha256Digest) -> BlockCommitment {
    let cfg = coding_config_for_participants(VALIDATORS as u16);
    BlockCommitment::from((block_digest, Sha256Digest::EMPTY, Sha256Digest::EMPTY, cfg))
}

pub fn build_all_yes_notarization(
    committee: &Committee,
    view: u64,
    parent_view: u64,
    commitment: BlockCommitment,
) -> Notarization<ConsensusScheme, BlockCommitment> {
    let proposal = Proposal {
        round: Round::new(Epoch::zero(), View::new(view)),
        parent: View::new(parent_view),
        payload: commitment,
    };
    let subject = Subject::Notarize {
        proposal: &proposal,
    };
    let quorum = N5f1::quorum(VALIDATORS as u32) as usize;
    let mut votes = Vec::with_capacity(quorum);
    for scheme in committee.schemes.iter().take(quorum) {
        scheme
            .reports()
            .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
        votes.push(scheme.sign(subject).expect("sign notarize"));
    }
    let certificate = committee
        .verifier
        .assemble(non_empty![@votes], &Sequential)
        .expect("assemble notarization");
    Notarization {
        proposal,
        certificate,
    }
}

pub fn make_transactions(senders: &[Account], count: usize, start_nonce: u64) -> Vec<Transaction> {
    let n_senders = senders.len();
    let recipient = Account::from_bytes([0xee; 32]);
    (0..count)
        .map(|i| {
            let sender_idx = i % n_senders;
            let round = (i / n_senders) as u64;
            Transaction {
                account: senders[sender_idx],
                epoch: Epoch::zero(),
                nonce: start_nonce + round,
                to: recipient,
                amount: 100 + (i as u64 & 0xff),
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub fn make_block(
    committee: &Committee,
    leader_idx: usize,
    view: u64,
    parent_view: u64,
    parent_commitment: BlockCommitment,
    height: u64,
    notarization: Option<Notarization<ConsensusScheme, BlockCommitment>>,
    transactions: Vec<Transaction>,
) -> Block {
    Block::new(
        SimplexContext {
            round: Round::new(Epoch::zero(), View::new(view)),
            leader: committee.participants[leader_idx].clone(),
            parent: (View::new(parent_view), parent_commitment),
        },
        Height::new(height),
        notarization,
        transactions,
    )
}

/// Runs a real `Checker` actor on a background `tokio::Runner` thread with storage under
/// `CARGO_TARGET_DIR` (never `/tmp`) and removes its storage directory on drop.
pub struct BenchChecker {
    pub mailbox: CheckerMailbox,
    pub context: rt_tokio::Context,
    shutdown: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
    storage_dir: PathBuf,
}

impl BenchChecker {
    pub fn start(tag_bits: u32, strategy: Rayon) -> Self {
        let base_target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("target"));
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let storage_dir = base_target.join(format!("mac-bench-chk-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&storage_dir);
        std::fs::create_dir_all(&storage_dir).expect("create bench storage dir");

        let (mb_tx, mb_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let dir_clone = storage_dir.clone();

        let handle = std::thread::spawn(move || {
            let cfg = rt_tokio::Config::new()
                .with_storage_directory(dir_clone)
                .with_worker_threads(2);
            rt_tokio::Runner::new(cfg).start(move |context| async move {
                let (actor, mailbox) = Checker::init_with_strategy(
                    context.child("checker"),
                    CheckerConfig {
                        partition_prefix: "bench_chk".into(),
                        binding: Binding::None,
                        tag_bits,
                        page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                        write_buffer: NZUsize!(4096),
                        replay_buffer: NZUsize!(4096),
                        mailbox_size: NZUsize!(64),
                    },
                    strategy,
                )
                .await;
                let actor_h = actor.start();
                let _ = mb_tx.send((mailbox, context.child("bench")));
                let _ = stop_rx.await;
                actor_h.abort();
                let _ = actor_h.await;
            });
        });

        let (mailbox, context) = mb_rx.recv().expect("checker initialized");
        Self {
            mailbox,
            context,
            shutdown: Some(stop_tx),
            handle: Some(handle),
            storage_dir,
        }
    }

    /// Runs an async closure on this runtime executor and waits for its output.
    pub fn block_on<T, F, Fut>(&self, label: &'static str, f: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(rt_tokio::Context) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
    {
        let handle = self.context.child(label).spawn(f);
        futures::executor::block_on(handle).expect("bench task must complete")
    }
}

impl Drop for BenchChecker {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            tx.send_lossy(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_dir_all(&self.storage_dir);
    }
}

/// Derives valid per-sender keys for validator 0 in epoch 0.
pub fn derive_sender_keys(checker: &CheckerMailbox, senders: &[Account]) -> Vec<TagKey> {
    futures::executor::block_on(async {
        let mut keys = Vec::with_capacity(senders.len());
        for &acct in senders {
            let key = checker
                .key(Epoch::zero(), acct)
                .await
                .expect("checker open")
                .expect("epoch 0 open");
            keys.push(key);
        }
        keys
    })
}

/// Builds `count` submissions with valid validator-0 MAC tags and 50-validator packed `Tags`.
pub fn build_valid_submissions(
    senders: &[Account],
    keys: &[TagKey],
    count: usize,
    tag_bits: u32,
    strategy: &Rayon,
) -> Vec<(Sha256Digest, Submission)> {
    let txs = make_transactions(senders, count, 0);
    let n_senders = senders.len();
    let indices: Vec<usize> = (0..count).collect();
    let proposer = Participant::new(0);
    strategy.map_collect_vec(&indices, |&i| {
        let tx = txs[i];
        let digest = tx.digest();
        let own_tag =
            keys[i % n_senders].tag(Binding::None, Epoch::zero(), proposer, &digest, tag_bits);
        let mut row = Vec::with_capacity(VALIDATORS);
        row.push(own_tag);
        for _ in 1..VALIDATORS {
            row.push(Tag::zero());
        }
        let tags = Tags::from_tags(tag_bits, row.into_iter());
        (
            digest,
            Submission {
                transaction: tx,
                tags,
            },
        )
    })
}

/// Builds valid `CheckEntry` list for validator 0 for `txs`.
pub fn build_check_entries(
    senders: &[Account],
    keys: &[TagKey],
    txs: &[Transaction],
    proposer: Participant,
    tag_bits: u32,
    strategy: &Rayon,
) -> Vec<CheckEntry> {
    let n_senders = senders.len();
    let indices: Vec<usize> = (0..txs.len()).collect();
    strategy.map_collect_vec(&indices, |&i| {
        let tx = txs[i];
        let digest = tx.digest();
        let tag = keys[i % n_senders].tag(Binding::None, tx.epoch, proposer, &digest, tag_bits);
        (tx.epoch, tx.account, digest, tag)
    })
}

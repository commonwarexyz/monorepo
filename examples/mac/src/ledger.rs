//! Post-finalization execution on `commonware_glue::executor` and `stateful::ordered`.
//!
//! Each finalized input block `H` settles the parent executed block's `pending` transactions using
//! the validator reports carried in `H.notarization`, applies the `yes` entries in order through
//! `commonware_glue::transfers::Selection` against one QMDB, and carries `H.transactions` forward
//! as the new `pending` list.
//!
//! ```text
//!   finalized input H { R, Tr_H }   +   parent executed P { pending = Tr_{H-1} }
//!                                  |
//!                                  v
//!                  status(H.R, n, |Tr_{H-1}|)  ->  yes / no (2f + 1 rule)
//!                                  |
//!                  yes entries -> transfers::Selection -> QMDB merkleize
//!                                  |
//!                                  v
//!          Executed H { settled for Tr_{H-1}, pending = Tr_H, state target }
//!                                  |
//!                      finalized hook (idempotent)
//!                 +----------------+----------------+
//!                 v                v                v
//!           pool eviction   Checker::raise + Epoch  publisher wake
//! ```

use crate::{
    checker::{Mailbox as CheckerMailbox, epoch_floor},
    pool::SharedPool,
    publish::WakeSender,
    report,
    session::server::{AccountReader, Mailbox as SessionMailbox},
    types::{
        Account, AccountState, Block, Executed, Outcome, StateTarget, Transaction, ValidatorKey,
    },
};
use commonware_consensus::{
    ancestry::Ancestry,
    types::{Epocher as _, FixedEpocher},
};
use commonware_cryptography::{Digested, Digestible as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_glue::{
    executor::Context as ExecutorContext,
    stateful::{
        db::{AttachableResolver, DatabaseSet, Shared, Unmerkleized as _},
        ordered::{Application as OrderedApplication, Execution},
    },
    transfers::Selection,
};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{Spawner, buffer::paged::CacheRef};
use commonware_storage::{
    Context as StorageContext,
    journal::{authenticated::Config as MerkleConfig, contiguous::fixed::Config as FixedLogConfig},
    mmr,
    qmdb::{
        any::unordered::fixed,
        sync::{self, Request, Source, source},
    },
    translator::{EightCap, Hashed},
};
use commonware_utils::{NZU64, NZUsize, Participant, ordered::Set};
use futures::StreamExt as _;
use rand_core::Rng;
use std::{
    collections::BTreeMap,
    future::{self, Future},
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
};
use tracing::info;

/// Seeded hashing translator for the in-memory QMDB account index.
///
/// `EightCap` indexes accounts by 64-bit keyed hash prefixes so per-bucket collision chains
/// stay short across millions of accounts.
pub type AccountTranslator = Hashed<EightCap>;

/// Single fixed-value unordered QMDB mapping [`Account`] to [`AccountState`].
pub type AccountDb<E, Par = Sequential> =
    fixed::Db<mmr::Family, E, Account, AccountState, Sha256, AccountTranslator, Par>;

/// Single-database [`DatabaseSet`] managed by `ordered::Stateful`.
pub type Databases<E, Par = Sequential> = Shared<AccountDb<E, Par>>;

/// Builds the QMDB configuration under `partition_prefix` with an index translator seeded by
/// `translator_seed`.
pub fn account_db_config(
    partition_prefix: &str,
    translator_seed: u64,
    page_cache: CacheRef,
    write_buffer: NonZeroUsize,
    replay_buffer: NonZeroUsize,
) -> fixed::Config<AccountTranslator, Sequential> {
    account_db_config_with_strategy(
        partition_prefix,
        translator_seed,
        page_cache,
        write_buffer,
        replay_buffer,
        NZU64!(64),
        Sequential,
    )
}

/// Builds the QMDB configuration with caller-chosen `items_per_blob` and parallel `strategy`.
pub fn account_db_config_with_strategy<Par: Strategy>(
    partition_prefix: &str,
    translator_seed: u64,
    page_cache: CacheRef,
    write_buffer: NonZeroUsize,
    replay_buffer: NonZeroUsize,
    items_per_blob: NonZeroU64,
    strategy: Par,
) -> fixed::Config<AccountTranslator, Par> {
    fixed::Config {
        merkle: MerkleConfig {
            partition: format!("{partition_prefix}-qmdb-mmr"),
            replay_buffer,
            strategy,
            resident_height: Default::default(),
        },
        log: FixedLogConfig {
            partition: format!("{partition_prefix}-qmdb-log"),
            items_per_blob,
            page_cache,
            write_buffer,
            replay_buffer,
        },
        translator: Hashed::from_seed(translator_seed, EightCap),
        init_cache: Some(NZUsize!(1024)),
        init_buffer: NZUsize!(64 * 1024),
        init_concurrency: NZUsize!(2),
    }
}

/// Seeds genesis account balances into an empty account QMDB and returns its committed target.
///
/// If the database is already past its initial empty state (for example on restart), seeding is
/// skipped and the current database target is returned unchanged. The executor calls
/// `Ledger::genesis` only when no applied cursor exists yet, so on restart this target is unused.
pub async fn seed_genesis<E: StorageContext + Spawner, Par: Strategy>(
    context: E,
    config: fixed::Config<AccountTranslator, Par>,
    balances: &[(Account, u64)],
) -> StateTarget {
    let db = <AccountDb<E, Par> as sync::Database>::init(context, config, None)
        .await
        .expect("account database must open for genesis seeding");
    let current = sync::Database::target(&db);
    if current != <Databases<E, Par> as DatabaseSet<E>>::initial_sync_targets() {
        return current;
    }

    // Canonicalize into sorted Account order and skip zero balances so every validator commits
    // to the exact same genesis state root.
    let mut canonical = BTreeMap::<Account, u64>::new();
    for &(account, amount) in balances {
        if amount == 0 {
            continue;
        }
        canonical
            .entry(account)
            .and_modify(|bal| {
                *bal = bal
                    .checked_add(amount)
                    .expect("genesis balance sum overflow");
            })
            .or_insert(amount);
    }
    if canonical.is_empty() {
        return current;
    }

    let mut batch = db.new_batch();
    for (account, balance) in canonical {
        batch = batch.write(
            account,
            Some(AccountState {
                balance,
                nonce: 0,
                bitmap: 0,
            }),
        );
    }
    let merkleized = batch
        .merkleize(&db)
        .await
        .expect("genesis batch must merkleize");
    let db = db
        .apply_batch(merkleized)
        .await
        .expect("genesis batch must apply");
    let (db, sync_handle) = db.start_sync().await.expect("genesis sync must start");
    sync_handle.await.expect("genesis sync must finish");
    sync::Database::target(&db)
}

/// No-op state-sync resolver for configurations that always replay from genesis.
pub struct NoopResolver<E: StorageContext + Spawner, Par: Strategy = Sequential>(
    PhantomData<fn() -> (E, Par)>,
);

impl<E: StorageContext + Spawner, Par: Strategy> Default for NoopResolver<E, Par> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<E: StorageContext + Spawner, Par: Strategy> Clone for NoopResolver<E, Par> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}

impl<E: StorageContext + Spawner, Par: Strategy> Source for NoopResolver<E, Par> {
    type Family = <Databases<E, Par> as Source>::Family;
    type Digest = <Databases<E, Par> as Source>::Digest;
    type Op = <Databases<E, Par> as Source>::Op;
    type Error = <Databases<E, Par> as Source>::Error;

    fn serve(
        &self,
        _request: Request<Self::Family>,
    ) -> impl Future<Output = source::Result<Self>> + Send {
        future::pending()
    }
}

impl<E: StorageContext + Spawner, Par: Strategy> AttachableResolver<AccountDb<E, Par>>
    for NoopResolver<E, Par>
{
    async fn attach_database(&self, _database: Shared<AccountDb<E, Par>>) {}
}

/// Deterministic ordered-mode stateful application executing finalized MAC blocks.
pub struct Ledger<E: StorageContext + Rng + Spawner, Par: Strategy = Sequential> {
    participants: Set<ValidatorKey>,
    genesis_target: StateTarget,
    my_index: Participant,
    key_epocher: FixedEpocher,
    pool: SharedPool,
    checker: CheckerMailbox,
    sessions: SessionMailbox,
    publisher_wake: Option<WakeSender>,
    strategy: Par,
    _marker: PhantomData<fn() -> E>,
}

impl<E: StorageContext + Rng + Spawner, Par: Strategy> Clone for Ledger<E, Par> {
    fn clone(&self) -> Self {
        Self {
            participants: self.participants.clone(),
            genesis_target: self.genesis_target.clone(),
            my_index: self.my_index,
            key_epocher: self.key_epocher.clone(),
            pool: self.pool.clone(),
            checker: self.checker.clone(),
            sessions: self.sessions.clone(),
            publisher_wake: self.publisher_wake.clone(),
            strategy: self.strategy.clone(),
            _marker: PhantomData,
        }
    }
}

impl<E: StorageContext + Rng + Spawner> Ledger<E, Sequential> {
    /// Creates a new ledger application committing genesis to `genesis_target`.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        participants: Set<ValidatorKey>,
        genesis_target: StateTarget,
        my_index: Participant,
        key_epocher: FixedEpocher,
        pool: SharedPool,
        checker: CheckerMailbox,
        sessions: SessionMailbox,
        publisher_wake: Option<WakeSender>,
    ) -> Self {
        Self::new_with_strategy(
            participants,
            genesis_target,
            my_index,
            key_epocher,
            pool,
            checker,
            sessions,
            publisher_wake,
            Sequential,
        )
    }
}

impl<E: StorageContext + Rng + Spawner, Par: Strategy> Ledger<E, Par> {
    /// Creates a new ledger application using `strategy` for parallel settlement and QMDB.
    #[allow(clippy::too_many_arguments)]
    pub const fn new_with_strategy(
        participants: Set<ValidatorKey>,
        genesis_target: StateTarget,
        my_index: Participant,
        key_epocher: FixedEpocher,
        pool: SharedPool,
        checker: CheckerMailbox,
        sessions: SessionMailbox,
        publisher_wake: Option<WakeSender>,
        strategy: Par,
    ) -> Self {
        Self {
            participants,
            genesis_target,
            my_index,
            key_epocher,
            pool,
            checker,
            sessions,
            publisher_wake,
            strategy,
            _marker: PhantomData,
        }
    }
}

impl<E, Par> OrderedApplication<E> for Ledger<E, Par>
where
    E: StorageContext + Rng + Spawner,
    Par: Strategy,
{
    type Input = Block;
    type Block = Executed;
    type Databases = Databases<E, Par>;
    type Captured = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        block.state.clone()
    }

    // Invoked by Executor::init only while no applied cursor exists, when genesis_target
    // commits to the seeded genesis state.
    async fn genesis(&mut self) -> Self::Block {
        Executed::genesis(self.genesis_target.clone())
    }

    #[commonware_macros::boxed]
    async fn execute(
        &mut self,
        (mut rng, context): (E, ExecutorContext<Sha256Digest>),
        ancestry: impl Ancestry<Self::Block>,
        input: Digested<Self::Input>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
    ) -> Execution<Self, E> {
        let parent = Box::pin(ancestry)
            .next()
            .await
            .expect("ancestry must yield the parent executed block");
        let parent_block = parent.inner();
        let input_block = input.inner();

        let leader_pos = self
            .participants
            .position(&input_block.context.leader)
            .expect("finalized block leader must be a committee participant");
        let leader =
            Participant::new(u32::try_from(leader_pos).expect("participant index fits u32"));

        // Settle the parent block's pending transactions using input.notarization (R).
        let (settled, merkleized) = if parent_block.pending.is_empty() {
            let merkleized = batches
                .merkleize()
                .await
                .expect("empty batch must merkleize");
            (Vec::new(), merkleized)
        } else {
            let r = input_block.notarization.as_ref().expect(
                "finalized block with non-empty parent pending must carry parent notarization R",
            );
            let parent_input = parent_block
                .input
                .expect("parent with pending transactions must name an input digest");
            assert_eq!(
                r.proposal.payload.block(),
                parent_input,
                "notarization R payload must match parent executed block input digest"
            );
            assert_eq!(
                r.proposal.round.view(),
                input_block.context.parent.0,
                "notarization R view must match input parent view"
            );

            let n = u32::try_from(self.participants.len()).expect("committee size fits u32");
            let statuses = report::status(r.certificate.reports(), n, parent_block.pending.len());
            let yes_txs: Vec<Transaction> = parent_block
                .pending
                .iter()
                .zip(&statuses)
                .filter_map(|(&tx, &ok)| ok.then_some(tx))
                .collect();

            let (accepted, merkleized) = if yes_txs.is_empty() {
                let merkleized = batches
                    .merkleize()
                    .await
                    .expect("no-yes batch must merkleize");
                (Vec::new(), merkleized)
            } else {
                // Selection::keys() is insertion-ordered, so a runtime RNG seed prevents
                // hash-collision attacks on user-chosen recipient accounts without affecting
                // deterministic execution output.
                let mut selection = Selection::<Account, AccountState>::with_seed(rng.next_u64());
                let touched = selection.touch(&yes_txs);
                let keys: Vec<&Account> = selection.keys()[touched].iter().collect();
                let (staged, reads) = batches
                    .stage(&keys)
                    .await
                    .expect("staging account reads must succeed");
                selection.register(reads);
                let accepted = selection.apply(&yes_txs);
                let slots = selection.settle(&self.strategy);
                let merkleized = staged
                    .merkleize(slots, Vec::new())
                    .await
                    .expect("merkleizing settled batch must succeed");
                (accepted, merkleized)
            };

            let digests = self
                .strategy
                .map_collect_vec(&parent_block.pending, |tx| tx.digest());
            let mut accepted_iter = accepted.into_iter();
            let mut settled = Vec::with_capacity(parent_block.pending.len());
            for ((&tx, digest), ok) in parent_block.pending.iter().zip(digests).zip(statuses) {
                let outcome = if !ok {
                    Outcome::Rejected
                } else if accepted_iter.next().expect("one accepted flag per yes tx") {
                    Outcome::Applied
                } else {
                    Outcome::Dropped
                };
                settled.push((tx.account, digest, outcome));
            }
            (settled, merkleized)
        };

        // Always return Execution::Changed so capture and finalized fire on every height.
        let state = merkleized.target();
        let block = Executed {
            height: context.height,
            parent: parent.digest(),
            input: Some(context.input),
            leader: Some(leader),
            state,
            settled,
            pending: input_block.transactions.clone(),
        };
        Execution::Changed { block, merkleized }
    }

    async fn capture(
        &mut self,
        _context: E,
        _block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> Self::Captured {
    }

    async fn finalized(
        &mut self,
        _context: E,
        block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        // Every step below is safe to repeat if finalized fires twice for the same block.
        // The single await on checker.raise cannot form a cycle because Checker never calls back.
        // The publisher wake runs last and is skipped if Checker stopped.
        info!(
            height = %block.height,
            digest = %block.digest(),
            state = ?block.state,
            settled = block.settled.len(),
            pending = block.pending.len(),
            "executed block"
        );

        // Prune every non-rejected settled transaction regardless of leader (so another
        // leader's accepted block clears our pool while a Byzantine leader's rejected block
        // leaves our copy intact), plus our own pending block's transactions immediately.
        let mut prune_digests: Vec<Sha256Digest> = block
            .settled
            .iter()
            .filter_map(|&(_, digest, outcome)| (outcome != Outcome::Rejected).then_some(digest))
            .collect();
        if block.leader == Some(self.my_index) && !block.pending.is_empty() {
            prune_digests.extend(
                self.strategy
                    .map_collect_vec(&block.pending, |tx| tx.digest()),
            );
        }
        self.pool.on_executed(block.height, prune_digests);

        if let Some(info) = self.key_epocher.containing(block.height) {
            let epoch = info.epoch();
            self.pool.prune_below(epoch_floor(epoch));
            match self.checker.raise(epoch).await {
                Ok(true) => self.sessions.epoch_changed(epoch),
                Ok(false) => {}
                Err(_) => return,
            }
        }

        if let Some(wake) = &self.publisher_wake {
            wake.send_lossy(());
        }
    }
}

/// Reads an account's applied state from `databases`, returning default zeros if absent.
pub async fn read_account<E: StorageContext, Par: Strategy>(
    databases: &Databases<E, Par>,
    account: &Account,
) -> AccountState {
    databases
        .read()
        .await
        .get(account)
        .await
        .expect("account database read must succeed")
        .unwrap_or_default()
}

impl<E: StorageContext, Par: Strategy> AccountReader for Databases<E, Par> {
    fn read_account(
        &self,
        account: Account,
    ) -> Pin<Box<dyn Future<Output = AccountState> + Send + '_>> {
        Box::pin(async move { read_account(self, &account).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        checker::{Checker, Config as CheckerConfig},
        publish::wake_channel,
        scheme::fixture,
        session::server::{Config as ServerConfig, Server},
        tag::Binding,
        types::{Block, BlockCommitment, ConsensusScheme},
    };
    use commonware_consensus::{
        ancestry::from_iter,
        marshal::coding::types::coding_config_for_participants,
        simplex::types::Context as SimplexContext,
        types::{Epoch, Height, Round, View},
    };
    use commonware_cryptography::{
        Digest as _,
        ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    };
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU16, test_rng};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    async fn make_test_ledger(
        context: &deterministic::Context,
        prefix: &str,
        port: u16,
        participants: Set<ValidatorKey>,
        target: StateTarget,
    ) -> Ledger<deterministic::Context> {
        let mut rng = test_rng();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let (checker, checker_mb) = Checker::init(
            context.child("chk"),
            CheckerConfig {
                partition_prefix: format!("{prefix}-chk"),
                binding: Binding::Proposer,
                tag_bits: 64,
                page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                write_buffer: NZUsize!(4096),
                replay_buffer: NZUsize!(4096),
                mailbox_size: NZUsize!(64),
            },
        )
        .await;
        let _ch = checker.start();
        let pool = SharedPool::new(16, 64);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let srv_cfg = ServerConfig::default_with(addr, Participant::new(0), 6, 64, val_sk);
        let (server, srv_mb) = Server::init(
            context.child("srv"),
            srv_cfg,
            checker_mb.clone(),
            pool.clone(),
        )
        .await
        .unwrap();
        let _sh = server.start();
        Ledger::new(
            participants,
            target,
            Participant::new(0),
            FixedEpocher::new(NZU64!(100)),
            pool,
            checker_mb,
            srv_mb,
            None,
        )
    }

    #[test]
    fn seed_genesis_is_canonical_and_idempotent_across_reopen() {
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        let zero = Account::from_bytes([3u8; 32]);
        let runner = deterministic::Runner::seeded(17);
        let (first_target, checkpoint) = runner.start_and_recover(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg_a = account_db_config("g_a", 1, cache.clone(), NZUsize!(4096), NZUsize!(4096));
            let cfg_b = account_db_config("g_b", 2, cache.clone(), NZUsize!(4096), NZUsize!(4096));
            // Different input orderings and zero-balance entries produce identical targets.
            let t_a = seed_genesis(
                context.child("a"),
                cfg_a.clone(),
                &[(bob, 200), (alice, 500), (zero, 0)],
            )
            .await;
            let t_b = seed_genesis(context.child("b"), cfg_b, &[(alice, 500), (bob, 200)]).await;
            assert_eq!(t_a, t_b);
            // Re-running seed_genesis on a seeded DB skips seeding and keeps the same target.
            let t_again = seed_genesis(context.child("a2"), cfg_a.clone(), &[(alice, 999)]).await;
            assert_eq!(t_again, t_a);
            let db =
                <AccountDb<deterministic::Context> as commonware_glue::stateful::db::ManagedDb<
                    _,
                >>::init(context.child("read"), cfg_a, Some(t_a.clone()))
                .await
                .unwrap();
            let shared = Shared::new("test", db);
            assert_eq!(
                read_account(&shared, &alice).await,
                AccountState {
                    balance: 500,
                    nonce: 0,
                    bitmap: 0
                }
            );
            assert_eq!(
                read_account(&shared, &bob).await,
                AccountState {
                    balance: 200,
                    nonce: 0,
                    bitmap: 0
                }
            );
            assert_eq!(read_account(&shared, &zero).await, AccountState::default());
            t_a
        });
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg_a = account_db_config("g_a", 3, cache, NZUsize!(4096), NZUsize!(4096));
            let reopened = seed_genesis(context.child("reopen"), cfg_a, &[(alice, 1)]).await;
            assert_eq!(reopened, first_target);
        });
    }

    #[test]
    #[should_panic(expected = "must carry parent notarization R")]
    fn execute_panics_when_parent_pending_non_empty_and_r_missing() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_LEDGER_PANIC", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        let _scheme_check: fn(&ConsensusScheme) = |_| {};

        deterministic::Runner::seeded(19).start(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg = account_db_config("panic_r", 10, cache, NZUsize!(4096), NZUsize!(4096));
            let target = seed_genesis(context.child("seed"), cfg.clone(), &[(alice, 100)]).await;
            let db =
                <AccountDb<deterministic::Context> as commonware_glue::stateful::db::ManagedDb<
                    _,
                >>::init(context.child("db"), cfg, Some(target.clone()))
                .await
                .unwrap();
            let shared = Shared::new("panic_db", db);
            let mut ledger = make_test_ledger(
                &context,
                "panic_r",
                19_411,
                participants.clone(),
                target.clone(),
            )
            .await;

            let pending_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 10,
            };
            let parent = Digested::compute(
                Executed {
                    height: Height::new(1),
                    parent: Sha256Digest::EMPTY,
                    input: Some(Sha256Digest::from([1u8; 32])),
                    leader: Some(Participant::new(0)),
                    state: target,
                    settled: Vec::new(),
                    pending: vec![pending_tx],
                },
                &Sequential,
            )
            .await;
            let input = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(1), test_commitment(Sha256Digest::from([1u8; 32]))),
                    },
                    height: Height::new(2),
                    notarization: None,
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let batches = shared.new_batches().await;
            let exec_ctx = ExecutorContext {
                height: Height::new(2),
                input: input.digest(),
            };
            let _ = ledger
                .execute(
                    (context.child("exec"), exec_ctx),
                    from_iter([parent]),
                    input,
                    batches,
                )
                .await;
        });
    }

    fn test_commitment(block: Sha256Digest) -> BlockCommitment {
        let cfg = coding_config_for_participants(6);
        BlockCommitment::from((block, Sha256Digest::EMPTY, Sha256Digest::EMPTY, cfg))
    }

    fn build_notarization(
        fix: &crate::scheme::Fixture,
        view: u64,
        payload: BlockCommitment,
        report: &crate::report::Report,
    ) -> commonware_consensus::simplex::types::Notarization<ConsensusScheme, BlockCommitment> {
        use commonware_consensus::simplex::types::{Notarization, Proposal, Subject};
        use commonware_cryptography::certificate::Scheme as _;
        use commonware_utils::non_empty;

        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(view.saturating_sub(1)),
            payload,
        };
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let mut votes = Vec::new();
        for s in &fix.schemes {
            s.reports()
                .insert(proposal.round, proposal.payload.as_ref(), report.clone());
            votes.push(s.sign(subject).unwrap());
        }
        let cert = fix
            .verifier
            .assemble(non_empty![@votes], &Sequential)
            .unwrap();
        Notarization {
            proposal,
            certificate: cert,
        }
    }

    #[test]
    fn execute_mixed_pending_outcomes_states_and_deterministic_replay() {
        use crate::report::Report;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_LEDGER_MIX", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        let carol = Account::from_bytes([3u8; 32]);

        deterministic::Runner::seeded(23).start(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg = account_db_config("mix_exec", 11, cache, NZUsize!(4096), NZUsize!(4096));
            let target = seed_genesis(
                context.child("seed"),
                cfg.clone(),
                &[(alice, 100), (bob, 10)],
            )
            .await;
            let db =
                <AccountDb<deterministic::Context> as commonware_glue::stateful::db::ManagedDb<
                    _,
                >>::init(context.child("db"), cfg, Some(target.clone()))
                .await
                .unwrap();
            let shared = Shared::new("mix_db", db);
            let mut ledger = make_test_ledger(
                &context,
                "mix_exec",
                19_412,
                participants.clone(),
                target.clone(),
            )
            .await;

            // Mixed pending list:
            // 0: forged (status no) -> Rejected
            // 1: valid transfer alice -> bob (30, nonce 0) -> Applied
            // 2: exact duplicate of 1 (same nonce 0) -> Dropped
            // 3: overdraw alice -> bob (500, nonce 1) -> Dropped
            // 4: self-transfer alice -> alice (20, nonce 1) -> Applied (balance unchanged, nonce 2)
            // 5: zero-amount alice -> carol (0, nonce 2) -> Applied (nonce 3, carol untouched)
            let pending = vec![
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 9,
                    to: bob,
                    amount: 5,
                },
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 0,
                    to: bob,
                    amount: 30,
                },
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 0,
                    to: bob,
                    amount: 30,
                },
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 1,
                    to: bob,
                    amount: 500,
                },
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 1,
                    to: alice,
                    amount: 20,
                },
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 2,
                    to: carol,
                    amount: 0,
                },
            ];
            let report = Report::new(&[false, true, true, true, true, true]);
            let parent_input = Sha256Digest::from([7u8; 32]);
            let parent_commitment = test_commitment(parent_input);
            let r = build_notarization(&fix, 1, parent_commitment, &report);

            let parent = Digested::compute(
                Executed {
                    height: Height::new(1),
                    parent: Sha256Digest::EMPTY,
                    input: Some(parent_input),
                    leader: Some(Participant::new(0)),
                    state: target,
                    settled: Vec::new(),
                    pending: pending.clone(),
                },
                &Sequential,
            )
            .await;
            let input = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(1), parent_commitment),
                    },
                    height: Height::new(2),
                    notarization: Some(r),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let exec_ctx = ExecutorContext {
                height: Height::new(2),
                input: input.digest(),
            };

            let batches1 = shared.new_batches().await;
            let Execution::Changed {
                block: exec1,
                merkleized: m1,
            } = ledger
                .execute(
                    (context.child("run1"), exec_ctx),
                    from_iter([parent.clone()]),
                    input.clone(),
                    batches1,
                )
                .await
            else {
                panic!("expected Execution::Changed");
            };

            // Re-executing the input with a fresh RNG context and fresh batches matches exactly.
            let batches2 = shared.new_batches().await;
            let Execution::Changed {
                block: exec2,
                merkleized: _,
            } = ledger
                .execute(
                    (context.child("run2"), exec_ctx),
                    from_iter([parent]),
                    input,
                    batches2,
                )
                .await
            else {
                panic!("expected Execution::Changed");
            };
            assert_eq!(exec1, exec2);
            assert_eq!(exec1.digest(), exec2.digest());

            let expected_settled = vec![
                (alice, pending[0].digest(), Outcome::Rejected),
                (alice, pending[1].digest(), Outcome::Applied),
                (alice, pending[2].digest(), Outcome::Dropped),
                (alice, pending[3].digest(), Outcome::Dropped),
                (alice, pending[4].digest(), Outcome::Applied),
                (alice, pending[5].digest(), Outcome::Applied),
            ];
            assert_eq!(exec1.settled, expected_settled);

            // Apply the merkleized batch and verify resulting account states in QMDB.
            shared.apply(m1).await;
            assert_eq!(
                read_account(&shared, &alice).await,
                AccountState {
                    balance: 70,
                    nonce: 3,
                    bitmap: 0
                }
            );
            assert_eq!(
                read_account(&shared, &bob).await,
                AccountState {
                    balance: 40,
                    nonce: 0,
                    bitmap: 0
                }
            );
            assert_eq!(read_account(&shared, &carol).await, AccountState::default());
        });
    }

    #[test]
    #[should_panic(expected = "payload must match parent executed block input digest")]
    fn execute_panics_when_r_payload_mismatches_parent() {
        use crate::report::Report;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_LEDGER_BADPAY", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        deterministic::Runner::seeded(24).start(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg = account_db_config("panic_pay", 12, cache, NZUsize!(4096), NZUsize!(4096));
            let target = seed_genesis(context.child("seed"), cfg.clone(), &[(alice, 100)]).await;
            let db =
                <AccountDb<deterministic::Context> as commonware_glue::stateful::db::ManagedDb<
                    _,
                >>::init(context.child("db"), cfg, Some(target.clone()))
                .await
                .unwrap();
            let shared = Shared::new("pay_db", db);
            let mut ledger = make_test_ledger(
                &context,
                "panic_pay",
                19_413,
                participants.clone(),
                target.clone(),
            )
            .await;
            let ptx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 1,
            };
            let r = build_notarization(
                &fix,
                1,
                test_commitment(Sha256Digest::from([99u8; 32])),
                &Report::empty(),
            );
            let parent = Digested::compute(
                Executed {
                    height: Height::new(1),
                    parent: Sha256Digest::EMPTY,
                    input: Some(Sha256Digest::from([1u8; 32])),
                    leader: Some(Participant::new(0)),
                    state: target,
                    settled: Vec::new(),
                    pending: vec![ptx],
                },
                &Sequential,
            )
            .await;
            let input = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(1), test_commitment(Sha256Digest::from([1u8; 32]))),
                    },
                    height: Height::new(2),
                    notarization: Some(r),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let batches = shared.new_batches().await;
            let _ = ledger
                .execute(
                    (
                        context.child("e"),
                        ExecutorContext {
                            height: Height::new(2),
                            input: input.digest(),
                        },
                    ),
                    from_iter([parent]),
                    input,
                    batches,
                )
                .await;
        });
    }

    #[test]
    #[should_panic(expected = "view must match input parent view")]
    fn execute_panics_when_r_view_mismatches_parent() {
        use crate::report::Report;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_LEDGER_BADVIEW", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        deterministic::Runner::seeded(25).start(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg = account_db_config("panic_view", 13, cache, NZUsize!(4096), NZUsize!(4096));
            let target = seed_genesis(context.child("seed"), cfg.clone(), &[(alice, 100)]).await;
            let db =
                <AccountDb<deterministic::Context> as commonware_glue::stateful::db::ManagedDb<
                    _,
                >>::init(context.child("db"), cfg, Some(target.clone()))
                .await
                .unwrap();
            let shared = Shared::new("view_db", db);
            let mut ledger = make_test_ledger(
                &context,
                "panic_view",
                19_414,
                participants.clone(),
                target.clone(),
            )
            .await;
            let ptx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 1,
            };
            let pin = Sha256Digest::from([1u8; 32]);
            let r = build_notarization(&fix, 7, test_commitment(pin), &Report::empty());
            let parent = Digested::compute(
                Executed {
                    height: Height::new(1),
                    parent: Sha256Digest::EMPTY,
                    input: Some(pin),
                    leader: Some(Participant::new(0)),
                    state: target,
                    settled: Vec::new(),
                    pending: vec![ptx],
                },
                &Sequential,
            )
            .await;
            let input = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(8)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(1), test_commitment(pin)),
                    },
                    height: Height::new(2),
                    notarization: Some(r),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let batches = shared.new_batches().await;
            let _ = ledger
                .execute(
                    (
                        context.child("e"),
                        ExecutorContext {
                            height: Height::new(2),
                            input: input.digest(),
                        },
                    ),
                    from_iter([parent]),
                    input,
                    batches,
                )
                .await;
        });
    }

    #[test]
    #[allow(clippy::large_futures)]
    fn finalized_updates_pool_raises_epoch_announces_wakes_and_is_idempotent() {
        use crate::{
            SESSION_NAMESPACE,
            session::{
                DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_HANDSHAKE_AGE, DEFAULT_SYNCHRONY_BOUND,
                build_upgrader, session_suite,
                wire::{Request, Response},
            },
            tag::{Tag, Tags},
            types::Submission,
        };
        use commonware_codec::{Copying, DecodeExt as _, Encode as _};
        use commonware_cryptography::Signer as _;
        use commonware_runtime::Network as _;
        use commonware_stream::Upgrader as _;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_LEDGER_FIN", 6);
        let participants: Set<ValidatorKey> = fix.participants.try_into().unwrap();
        let val_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let val_pk = val_sk.public_key();
        let alice_sk = MlDsaPrivateKey::<MlDsa65>::random(&mut rng);
        let alice = Account::from_public_key(&alice_sk.public_key());
        let bob = Account::from_bytes([2u8; 32]);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19_401);
        let max_size = Request::max_encode_size(6, 64) as u32;

        deterministic::Runner::seeded(29).start(move |context| async move {
            let cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg = account_db_config(
                "fin_hook",
                14,
                cache.clone(),
                NZUsize!(4096),
                NZUsize!(4096),
            );
            let target = seed_genesis(context.child("seed"), cfg.clone(), &[(alice, 100)]).await;
            let db =
                <AccountDb<deterministic::Context> as commonware_glue::stateful::db::ManagedDb<
                    _,
                >>::init(context.child("db"), cfg, Some(target.clone()))
                .await
                .unwrap();
            let shared = Shared::new("fin_db", db);

            let (checker, checker_mb) = Checker::init(
                context.child("chk"),
                CheckerConfig {
                    partition_prefix: "fin_hook_chk".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: cache,
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let checker_h = checker.start();

            let pool = SharedPool::new(16, 64);
            let srv_cfg = ServerConfig::default_with(addr, Participant::new(0), 6, 64, val_sk);
            let (server, srv_mb) = Server::init(
                context.child("srv"),
                srv_cfg,
                checker_mb.clone(),
                pool.clone(),
            )
            .await
            .unwrap();
            let _sh = server.start();

            // Dial Alice to observe live Response::Epoch announcements.
            let (sink, stream) = context.dial(addr).await.unwrap();
            let (mut tx, mut rx) = build_upgrader(
                alice_sk,
                DEFAULT_SYNCHRONY_BOUND,
                DEFAULT_MAX_HANDSHAKE_AGE,
                DEFAULT_HANDSHAKE_TIMEOUT,
            )
            .dial(
                context.child("dial"),
                SESSION_NAMESPACE,
                max_size,
                val_pk,
                session_suite(),
                stream,
                sink,
            )
            .await
            .unwrap();
            let first =
                Response::decode(Copying(rx.recv().await.unwrap().coalesce().as_ref())).unwrap();
            assert!(matches!(first, Response::Epoch { current } if current == Epoch::zero()));

            let (wake_tx, mut wake_rx) = wake_channel();
            let mut ledger = Ledger::new(
                participants,
                target.clone(),
                Participant::new(0),
                FixedEpocher::new(NZU64!(100)),
                pool.clone(),
                checker_mb.clone(),
                srv_mb,
                Some(wake_tx),
            );

            // Seed three epoch-0 submissions in the pool: own_tx (ordered by this validator),
            // other_tx (ordered by another leader), and stale_tx (pruned when epoch reaches 2).
            let mut dummy_tags = Tags::new(64);
            for _ in 0..6 {
                dummy_tags.push(&Tag::zero());
            }
            let own_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 10,
            };
            let other_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 7,
            };
            let stale_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 2,
                to: bob,
                amount: 5,
            };
            pool.insert(Submission {
                transaction: own_tx,
                tags: dummy_tags.clone(),
            });
            pool.insert(Submission {
                transaction: other_tx,
                tags: dummy_tags.clone(),
            });
            pool.insert(Submission {
                transaction: stale_tx,
                tags: dummy_tags,
            });
            assert_eq!(pool.len(), 3);

            let block_ep1 = Executed {
                height: Height::new(100),
                parent: Sha256Digest::EMPTY,
                input: Some(Sha256Digest::from([1u8; 32])),
                leader: Some(Participant::new(0)),
                state: target.clone(),
                settled: Vec::new(),
                pending: vec![own_tx],
            };
            ledger
                .finalized(context.child("f1"), &block_ep1, (), shared.readers())
                .await;

            // Pool removed own_tx and updated height, checker raised to epoch 1, session announced
            // epoch 1, and publisher wake fired.
            assert_eq!(pool.processed_height(), Height::new(100));
            assert!(!pool.contains(&own_tx.digest()));
            assert!(pool.contains(&other_tx.digest()));
            assert!(pool.contains(&stale_tx.digest()));
            assert_eq!(checker_mb.tip().await.unwrap(), Epoch::new(1));
            let ep1 =
                Response::decode(Copying(rx.recv().await.unwrap().coalesce().as_ref())).unwrap();
            assert!(matches!(ep1, Response::Epoch { current } if current == Epoch::new(1)));
            assert_eq!(wake_rx.try_recv(), Ok(()));

            // Re-running finalized for the same block (crash replay) is idempotent and does not
            // emit a duplicate Response::Epoch ahead of a subsequent reply.
            ledger
                .finalized(context.child("f1_dup"), &block_ep1, (), shared.readers())
                .await;
            assert_eq!(pool.processed_height(), Height::new(100));
            assert!(pool.contains(&other_tx.digest()));

            // Another leader settling other_tx Applied prunes it from this validator's pool,
            // while a Rejected settlement for stale_tx leaves stale_tx intact.
            let block_other_leader = Executed {
                height: Height::new(101),
                parent: block_ep1.digest(),
                input: Some(Sha256Digest::from([11u8; 32])),
                leader: Some(Participant::new(1)),
                state: target.clone(),
                settled: vec![
                    (alice, other_tx.digest(), Outcome::Applied),
                    (alice, stale_tx.digest(), Outcome::Rejected),
                ],
                pending: Vec::new(),
            };
            ledger
                .finalized(
                    context.child("f1_other"),
                    &block_other_leader,
                    (),
                    shared.readers(),
                )
                .await;
            assert_eq!(pool.processed_height(), Height::new(101));
            assert!(!pool.contains(&other_tx.digest()));
            assert!(pool.contains(&stale_tx.digest()));
            assert_eq!(checker_mb.tip().await.unwrap(), Epoch::new(1));
            assert_eq!(wake_rx.try_recv(), Ok(()));
            tx.send(Request::Account.encode()).await.unwrap();
            let after_dup =
                Response::decode(Copying(rx.recv().await.unwrap().coalesce().as_ref())).unwrap();
            assert!(
                matches!(after_dup, Response::Account(None)),
                "duplicate finalized must not re-announce epoch, got {after_dup:?}"
            );

            // Height 200 enters epoch 2 (floor 1), pruning epoch-0 stale_tx from pool and
            // announcing epoch 2.
            let block_ep2 = Executed {
                height: Height::new(200),
                parent: block_ep1.digest(),
                input: Some(Sha256Digest::from([2u8; 32])),
                leader: Some(Participant::new(1)),
                state: target.clone(),
                settled: Vec::new(),
                pending: Vec::new(),
            };
            ledger
                .finalized(context.child("f2"), &block_ep2, (), shared.readers())
                .await;
            assert_eq!(pool.len(), 0);
            assert_eq!(checker_mb.tip().await.unwrap(), Epoch::new(2));
            let ep2 =
                Response::decode(Copying(rx.recv().await.unwrap().coalesce().as_ref())).unwrap();
            assert!(matches!(ep2, Response::Epoch { current } if current == Epoch::new(2)));
            assert_eq!(wake_rx.try_recv(), Ok(()));

            // Stopping the checker causes finalized to return early before waking the publisher.
            checker_h.abort();
            let _ = checker_h.await;
            let block_ep3 = Executed {
                height: Height::new(300),
                parent: block_ep2.digest(),
                input: Some(Sha256Digest::from([3u8; 32])),
                leader: Some(Participant::new(1)),
                state: target,
                settled: Vec::new(),
                pending: Vec::new(),
            };
            ledger
                .finalized(context.child("f3"), &block_ep3, (), shared.readers())
                .await;
            assert_eq!(pool.processed_height(), Height::new(300));
            assert!(wake_rx.try_recv().is_err());
        });
    }

    #[test]
    fn state_root_is_independent_of_index_translator() {
        use commonware_storage::translator::OneCap;

        type OneCapDb = fixed::Db<
            mmr::Family,
            deterministic::Context,
            Account,
            AccountState,
            Sha256,
            Hashed<OneCap>,
            Sequential,
        >;

        deterministic::Runner::seeded(29).start(|context| async move {
            let cache_one = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cache_eight = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg_one = fixed::Config {
                merkle: MerkleConfig {
                    partition: "cmp-one-qmdb-mmr".to_string(),
                    replay_buffer: NZUsize!(4096),
                    strategy: Sequential,
                    resident_height: Default::default(),
                },
                log: FixedLogConfig {
                    partition: "cmp-one-qmdb-log".to_string(),
                    items_per_blob: NZU64!(64),
                    page_cache: cache_one,
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                },
                translator: Hashed::from_seed(42, OneCap),
                init_cache: Some(NZUsize!(1024)),
                init_buffer: NZUsize!(64 * 1024),
                init_concurrency: NZUsize!(2),
            };
            let cfg_eight =
                account_db_config("cmp-eight", 42, cache_eight, NZUsize!(4096), NZUsize!(4096));

            // 512 accounts across 256 one-byte buckets guarantee heavy collisions in OneCap.
            let accounts: Vec<Account> = (0u16..512)
                .map(|i| {
                    let mut bytes = [0u8; 32];
                    bytes[0..2].copy_from_slice(&i.to_be_bytes());
                    bytes[31] = (i as u8).wrapping_mul(17);
                    Account::from_bytes(bytes)
                })
                .collect();

            // Open both databases, apply an initial genesis batch, then apply an update batch.
            let db_one = OneCapDb::init(context.child("one_init"), cfg_one.clone(), None)
                .await
                .unwrap();
            let db_eight = AccountDb::init(context.child("eight_init"), cfg_eight.clone(), None)
                .await
                .unwrap();
            assert_eq!(db_one.root(), db_eight.root());

            let mut b_one = db_one.new_batch();
            let mut b_eight = db_eight.new_batch();
            for (i, &acct) in accounts.iter().enumerate() {
                let st = AccountState {
                    balance: 1_000 + i as u64,
                    nonce: 0,
                    bitmap: 0,
                };
                b_one = b_one.write(acct, Some(st));
                b_eight = b_eight.write(acct, Some(st));
            }
            let m_one = b_one.merkleize(&db_one).await.unwrap();
            let m_eight = b_eight.merkleize(&db_eight).await.unwrap();
            let db_one = db_one
                .apply_batch(m_one)
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();
            let db_eight = db_eight
                .apply_batch(m_eight)
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();
            assert_eq!(db_one.root(), db_eight.root());

            let mut u_one = db_one.new_batch();
            let mut u_eight = db_eight.new_batch();
            for (i, &acct) in accounts.iter().take(100).enumerate() {
                let st = AccountState {
                    balance: 500 + i as u64,
                    nonce: 1,
                    bitmap: 0,
                };
                u_one = u_one.write(acct, Some(st));
                u_eight = u_eight.write(acct, Some(st));
            }
            let m_one = u_one.merkleize(&db_one).await.unwrap();
            let m_eight = u_eight.merkleize(&db_eight).await.unwrap();
            let db_one = db_one
                .apply_batch(m_one)
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();
            let db_eight = db_eight
                .apply_batch(m_eight)
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();
            let expected_root = db_one.root();
            assert_eq!(expected_root, db_eight.root());
            drop((db_one, db_eight));

            // Reopen both databases from disk and confirm roots and lookups still match.
            let db_one = OneCapDb::init(context.child("one_reopen"), cfg_one, None)
                .await
                .unwrap();
            let db_eight = AccountDb::init(context.child("eight_reopen"), cfg_eight, None)
                .await
                .unwrap();
            assert_eq!(db_one.root(), expected_root);
            assert_eq!(db_eight.root(), expected_root);
            for &acct in &accounts {
                assert_eq!(
                    db_one.get(&acct).await.unwrap(),
                    db_eight.get(&acct).await.unwrap()
                );
            }
        });
    }

    #[test]
    fn execute_rayon_strategy_matches_sequential_over_multiple_blocks() {
        use crate::report::Report;
        use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
        use commonware_runtime::Clock as _;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_LEDGER_RAYON", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let accounts: Vec<Account> = (0u8..8).map(|i| Account::from_bytes([i + 1; 32])).collect();
        let genesis: Vec<(Account, u64)> = vec![
            (accounts[0], 500),
            (accounts[1], 300),
            (accounts[2], 100),
            (accounts[3], 50),
        ];

        // Three consecutive pending blocks with conflicting spends, self-transfers, insufficient
        // balances, zero-amount transfers, and valid fan-out transfers.
        let blocks_txs: Vec<(Vec<Transaction>, Vec<bool>)> = vec![
            (
                vec![
                    // Valid transfer a0 -> a1 (120, nonce 0).
                    Transaction {
                        account: accounts[0],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[1],
                        amount: 120,
                    },
                    // Conflicting same-nonce spend a0 -> a2 (50, nonce 0) -> Dropped.
                    Transaction {
                        account: accounts[0],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[2],
                        amount: 50,
                    },
                    // Self-transfer a1 -> a1 (40, nonce 0) -> Applied.
                    Transaction {
                        account: accounts[1],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[1],
                        amount: 40,
                    },
                    // Insufficient balance a3 -> a4 (500, nonce 0) -> Dropped.
                    Transaction {
                        account: accounts[3],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[4],
                        amount: 500,
                    },
                    // Forged tag (status false) a2 -> a5 (10, nonce 0) -> Rejected.
                    Transaction {
                        account: accounts[2],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[5],
                        amount: 10,
                    },
                    // Valid transfer a2 -> a5 (25, nonce 0) -> Applied.
                    Transaction {
                        account: accounts[2],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[5],
                        amount: 25,
                    },
                ],
                vec![true, true, true, true, false, true],
            ),
            (
                vec![
                    // Spend newly credited a5 -> a6 (20, nonce 0) -> Applied.
                    Transaction {
                        account: accounts[5],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[6],
                        amount: 20,
                    },
                    // Zero-amount self-transfer a3 -> a3 (0, nonce 0) -> Applied.
                    Transaction {
                        account: accounts[3],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[3],
                        amount: 0,
                    },
                    // Valid sequential nonces a0 -> a4 (100, nonce 1) and (200, nonce 2) -> Applied.
                    Transaction {
                        account: accounts[0],
                        epoch: Epoch::zero(),
                        nonce: 1,
                        to: accounts[4],
                        amount: 100,
                    },
                    Transaction {
                        account: accounts[0],
                        epoch: Epoch::zero(),
                        nonce: 2,
                        to: accounts[4],
                        amount: 200,
                    },
                    // Overdraw on remaining balance a0 (80 left) -> Dropped.
                    Transaction {
                        account: accounts[0],
                        epoch: Epoch::zero(),
                        nonce: 3,
                        to: accounts[7],
                        amount: 90,
                    },
                ],
                vec![true, true, true, true, true],
            ),
            (
                vec![
                    // Self-transfer exceeding balance a3 -> a3 (51, nonce 1) -> Dropped.
                    Transaction {
                        account: accounts[3],
                        epoch: Epoch::zero(),
                        nonce: 1,
                        to: accounts[3],
                        amount: 51,
                    },
                    // Valid transfer a4 -> a7 (150, nonce 0) -> Applied.
                    Transaction {
                        account: accounts[4],
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: accounts[7],
                        amount: 150,
                    },
                    // Duplicate nonce in same block a1 -> a2 (10, nonce 1) twice -> first Applied, second Dropped.
                    Transaction {
                        account: accounts[1],
                        epoch: Epoch::zero(),
                        nonce: 1,
                        to: accounts[2],
                        amount: 10,
                    },
                    Transaction {
                        account: accounts[1],
                        epoch: Epoch::zero(),
                        nonce: 1,
                        to: accounts[6],
                        amount: 10,
                    },
                ],
                vec![true, true, true, true],
            ),
        ];

        deterministic::Runner::seeded(31).start(move |context| async move {
            // Keep deterministic runtime ticking while Rayon OS threads complete async merkleize.
            let _rayon_tick = context.child("rayon_tick").spawn(|c| async move {
                loop {
                    std::thread::yield_now();
                    c.sleep(std::time::Duration::from_millis(1)).await;
                }
            });
            let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
            let cache_seq = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cache_par = CacheRef::new(NZU16!(1024), NZUsize!(16));
            let cfg_seq = account_db_config_with_strategy(
                "par_cmp_seq",
                77,
                cache_seq,
                NZUsize!(4096),
                NZUsize!(4096),
                NZU64!(64),
                Sequential,
            );
            let cfg_par = account_db_config_with_strategy(
                "par_cmp_par",
                77,
                cache_par,
                NZUsize!(4096),
                NZUsize!(4096),
                NZU64!(64),
                rayon.clone(),
            );
            let target_seq = seed_genesis(context.child("seed_seq"), cfg_seq.clone(), &genesis).await;
            let target_par = seed_genesis(context.child("seed_par"), cfg_par.clone(), &genesis).await;
            assert_eq!(target_seq, target_par);

            let db_seq = <AccountDb<deterministic::Context, Sequential> as commonware_glue::stateful::db::ManagedDb<_>>::init(
                context.child("db_seq"),
                cfg_seq,
                Some(target_seq.clone()),
            )
            .await
            .unwrap();
            let db_par = <AccountDb<deterministic::Context, Rayon> as commonware_glue::stateful::db::ManagedDb<_>>::init(
                context.child("db_par"),
                cfg_par,
                Some(target_par.clone()),
            )
            .await
            .unwrap();
            let shared_seq = Shared::new("seq_db", db_seq);
            let shared_par = Shared::new("par_db", db_par);

            let make_ledger_pair = || async {
                let (chk_s, chk_mb_s) = Checker::init(
                    context.child("chk_s"),
                    CheckerConfig {
                        partition_prefix: "par_cmp_chk_s".into(),
                        binding: Binding::Proposer,
                        tag_bits: 64,
                        page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                        write_buffer: NZUsize!(4096),
                        replay_buffer: NZUsize!(4096),
                        mailbox_size: NZUsize!(64),
                    },
                )
                .await;
                let h_s = chk_s.start();
                let (chk_p, chk_mb_p) = Checker::init(
                    context.child("chk_p"),
                    CheckerConfig {
                        partition_prefix: "par_cmp_chk_p".into(),
                        binding: Binding::Proposer,
                        tag_bits: 64,
                        page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                        write_buffer: NZUsize!(4096),
                        replay_buffer: NZUsize!(4096),
                        mailbox_size: NZUsize!(64),
                    },
                )
                .await;
                let h_p = chk_p.start();
                let mut sk_rng = test_rng();
                let sk = MlDsaPrivateKey::<MlDsa65>::random(&mut sk_rng);
                let pool_s = SharedPool::new(16, 64);
                let pool_p = SharedPool::new(16, 64);
                let (srv_s, smb_s) = Server::init(
                    context.child("srv_s"),
                    ServerConfig::default_with(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19_450),
                        Participant::new(0),
                        6,
                        64,
                        sk.clone(),
                    ),
                    chk_mb_s.clone(),
                    pool_s.clone(),
                )
                .await
                .unwrap();
                let sh_s = srv_s.start();
                let (srv_p, smb_p) = Server::init(
                    context.child("srv_p"),
                    ServerConfig::default_with(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19_451),
                        Participant::new(0),
                        6,
                        64,
                        sk,
                    ),
                    chk_mb_p.clone(),
                    pool_p.clone(),
                )
                .await
                .unwrap();
                let sh_p = srv_p.start();
                let l_seq = Ledger::new_with_strategy(
                    participants.clone(),
                    target_seq.clone(),
                    Participant::new(0),
                    FixedEpocher::new(NZU64!(100)),
                    pool_s,
                    chk_mb_s,
                    smb_s,
                    None,
                    Sequential,
                );
                let l_par = Ledger::new_with_strategy(
                    participants.clone(),
                    target_par.clone(),
                    Participant::new(0),
                    FixedEpocher::new(NZU64!(100)),
                    pool_p,
                    chk_mb_p,
                    smb_p,
                    None,
                    rayon.clone(),
                );
                (l_seq, l_par, (h_s, h_p, sh_s, sh_p))
            };
            let (mut l_seq, mut l_par, _handles) = make_ledger_pair().await;

            let mut parent_seq = Digested::compute(
                Executed {
                    height: Height::zero(),
                    parent: Sha256Digest::EMPTY,
                    input: None,
                    leader: None,
                    state: target_seq.clone(),
                    settled: Vec::new(),
                    pending: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let mut parent_par = parent_seq.clone();
            let mut prev_input = Sha256Digest::EMPTY;
            let mut prev_verdicts: Option<Vec<bool>> = None;

            // Execute 4 heights: heights 1..=3 order blocks_txs[0..3] (each settling the prior),
            // and height 4 settles blocks_txs[2].
            for step in 0..=blocks_txs.len() {
                let h = (step + 1) as u64;
                let txs = if step < blocks_txs.len() {
                    blocks_txs[step].0.clone()
                } else {
                    Vec::new()
                };
                let notarization = prev_verdicts.take().map(|verdicts| {
                    let report = Report::new(&verdicts);
                    build_notarization(&fix, h - 1, test_commitment(prev_input), &report)
                });
                let input = Digested::compute(
                    Block {
                        context: SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[step % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(prev_input)),
                        },
                        height: Height::new(h),
                        notarization,
                        transactions: txs,
                    },
                    &Sequential,
                )
                .await;
                let exec_ctx = ExecutorContext {
                    height: Height::new(h),
                    input: input.digest(),
                };
                let b_seq = shared_seq.new_batches().await;
                let b_par = shared_par.new_batches().await;
                let Execution::Changed {
                    block: exec_seq,
                    merkleized: m_seq,
                } = l_seq
                    .execute(
                        (context.child("ex_s").with_attribute("h", h), exec_ctx),
                        from_iter([parent_seq.clone()]),
                        input.clone(),
                        b_seq,
                    )
                    .await
                else {
                    panic!("expected Changed for sequential at height {h}");
                };
                let Execution::Changed {
                    block: exec_par,
                    merkleized: m_par,
                } = l_par
                    .execute(
                        (context.child("ex_p").with_attribute("h", h), exec_ctx),
                        from_iter([parent_par.clone()]),
                        input.clone(),
                        b_par,
                    )
                    .await
                else {
                    panic!("expected Changed for rayon at height {h}");
                };
                shared_seq.apply(m_seq).await;
                shared_par.apply(m_par).await;

                assert_eq!(exec_seq.digest(), exec_par.digest(), "height {h} digest mismatch");
                assert_eq!(exec_seq.state, exec_par.state, "height {h} state root mismatch");
                assert_eq!(exec_seq.settled, exec_par.settled, "height {h} settled mismatch");
                assert_eq!(exec_seq.pending, exec_par.pending, "height {h} pending mismatch");

                parent_seq = Digested::compute(exec_seq, &Sequential).await;
                parent_par = Digested::compute(exec_par, &Sequential).await;
                prev_input = input.digest();
                if step < blocks_txs.len() {
                    prev_verdicts = Some(blocks_txs[step].1.clone());
                }
            }

            for &acct in &accounts {
                assert_eq!(
                    read_account(&shared_seq, &acct).await,
                    read_account(&shared_par, &acct).await
                );
            }
        });
    }
}

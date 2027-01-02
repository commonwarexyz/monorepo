//! A host can add a Falcon-signed transaction and a native contract using
//! only public interfaces. Storage slot 2 at `READ` holds the signer's key hash.
#![recursion_limit = "256"]

#[path = "support/chain.rs"]
mod chain;

use alloy_consensus::{Header, Transaction, TxEip1559, transaction::Recovered};
use alloy_eips::{
    eip2718::Typed2718,
    eip2930::{AccessList, AccessListItem},
    eip7702::SignedAuthorization,
};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, bytes, keccak256};
use alloy_rlp::{Decodable as _, Encodable as _};
use chain::{Databases, build_next, configured_proposer};
use commonware_codec::{Copying, DecodeExt as _, EncodeSize as _, FixedSize as _};
use commonware_consensus::simplex::marshal::ancestry;
use commonware_cryptography::{Digested, Secret, Signer as _, Verifier as _};
use commonware_cryptography_fn_dsa::{self as falcon, FnDsa512};
use commonware_evm::{
    BaseFee, EvmConfig, Fork, Forks, GenesisAccount, Mempool, MempoolConfig, MempoolError,
    NodeHandle,
    node::StateReader,
    parallel::execute_sequential,
    state::PreloadedDb,
    types::state::{account_key, storage_db_key, storage_value_u256},
};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, AaAuthMode, CustomTransaction, CwBlockEnv, CwEvmTypes, CwHooks,
    CwTxEnvelope, DEFAULT_CHAIN_ID, Extension, ExtensionRegistry, NATIVE_AA, TxAaNative,
    aa::{
        CryptoError,
        verification::{Batch, Check, TransactionWitness},
        wots::wallet::Wallet,
    },
    build_evm,
    evm::{DATA_FLOOR_PER_BYTE, MAX_TX_BYTES},
    signing_key,
    tx::TX_AA_NATIVE_TYPE,
};
use commonware_glue::stateful::{Application as _, ExecutionError, Finality, db::DatabaseSet as _};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
use commonware_utils::sync::Mutex;
use evm2::{
    env::BlockEnv,
    ethereum::eip1559,
    evm::{AccountInfo, InMemoryDB, handler::DefaultTxHandlerHooks, precompile::PrecompileOutput},
    precompiles::{Precompile, PrecompileId, Precompiles},
    registry::{self, HandlerError},
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const TYPE: u8 = 0x70;
const DOMAIN: &[u8] = b"_COMMONWARE_EVM_TEST_FALCON_TX";
const GAS: u64 = 150_000;
const SENDER: Address = address!("0101010101010101010101010101010101010101");
const TARGET: Address = address!("0000000000000000000000000000000000000210");
const READ: Address = address!("0202020202020202020202020202020202020202");
const BALANCE: u64 = 10_000_000;
const BASE_FEE: u64 = 7;
const TIP: u64 = 2;
static SCANS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct TestTx(TxEip1559, Witness);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Witness {
    public: falcon::PublicKey<FnDsa512>,
    signature: falcon::Signature<FnDsa512>,
    digest: B256,
}

impl TransactionWitness for Witness {
    fn verify(&self) -> Result<(), CryptoError> {
        self.public
            .verify(DOMAIN, self.digest.as_slice(), &self.signature)
            .then_some(())
            .ok_or(CryptoError::VerificationFailed)
    }
}

fn key() -> falcon::PrivateKey<FnDsa512> {
    falcon::PrivateKey::from_seed(99)
}

fn active_key() -> U256 {
    keccak256(key().public_key().as_ref()).into()
}

impl Typed2718 for TestTx {
    fn ty(&self) -> u8 {
        TYPE
    }
}

impl CustomTransaction for TestTx {
    fn authorization(
        &self,
        _sender: Address,
        _hint: Option<B256>,
        read: &mut dyn FnMut(Address, U256),
    ) {
        read(READ, U256::from(2));
    }
}

impl Transaction for TestTx {
    fn chain_id(&self) -> Option<u64> {
        self.0.chain_id()
    }
    fn nonce(&self) -> u64 {
        self.0.nonce()
    }
    fn gas_limit(&self) -> u64 {
        self.0.gas_limit()
    }
    fn gas_price(&self) -> Option<u128> {
        self.0.gas_price()
    }
    fn max_fee_per_gas(&self) -> u128 {
        self.0.max_fee_per_gas()
    }
    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.0.max_priority_fee_per_gas()
    }
    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        None
    }
    fn priority_fee_or_price(&self) -> u128 {
        self.0.priority_fee_or_price()
    }
    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.0.effective_gas_price(base_fee)
    }
    fn is_dynamic_fee(&self) -> bool {
        true
    }
    fn kind(&self) -> TxKind {
        self.0.kind()
    }
    fn is_create(&self) -> bool {
        self.0.is_create()
    }
    fn value(&self) -> U256 {
        self.0.value()
    }
    fn input(&self) -> &Bytes {
        self.0.input()
    }
    fn access_list(&self) -> Option<&AccessList> {
        self.0.access_list()
    }
    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        None
    }
    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        None
    }
}

fn decode(input: &mut &[u8], _: u64) -> Result<(Arc<dyn CustomTransaction>, Address), String> {
    // The digest covers the type and every EVM field, including the chain ID.
    let raw = *input;
    let (ty, body) = raw.split_first().ok_or("missing type")?;
    if *ty != TYPE {
        return Err("unknown test type".into());
    }
    *input = body;
    let tx = TxEip1559::decode(input).map_err(|e| e.to_string())?;
    let digest = keccak256(&raw[..raw.len() - input.len()]);
    let (pk, sig) = input
        .split_at_checked(falcon::PublicKey::<FnDsa512>::SIZE)
        .ok_or("missing signer")?;
    let public = falcon::PublicKey::decode(Copying(pk)).map_err(|e| e.to_string())?;
    let signature = falcon::Signature::decode(Copying(sig)).map_err(|e| e.to_string())?;
    *input = &[];
    Ok((
        Arc::new(TestTx(
            tx,
            Witness {
                public,
                signature,
                digest,
            },
        )),
        SENDER,
    ))
}

fn extract(envelope: &CwTxEnvelope) -> Option<&TxEip1559> {
    envelope.as_custom::<TestTx>().map(|tx| &tx.0)
}

fn configure(registry: &mut ExtensionRegistry<'_>, precompiles: &mut Precompiles<CwEvmTypes>) {
    registry.register(
        TYPE,
        extract,
        registry::handler(
            |req| {
                // Even a cached signature must match the live owner.
                let tx = req.envelope.as_custom::<TestTx>().unwrap();
                let witness = &tx.1;
                let mut owner = signing_key(req.host, &READ, U256::from(2))?;
                let active = owner.current();
                if active != U256::from_be_bytes(keccak256(witness.public.as_ref()).0) {
                    return Err(HandlerError::external(CryptoError::VerificationFailed));
                }
                if let Some(next) = tx.input().first_chunk::<32>() {
                    owner.set(U256::from_be_bytes(*next));
                }
                req.host
                    .ext_mut()
                    .verify_witness(witness.clone())
                    .map_err(HandlerError::external)?;
                eip1559::prepare_with_hooks::<CwEvmTypes, CwHooks>(req)
            },
            eip1559::execute_prepared::<CwEvmTypes, CwHooks>,
        ),
    );
    precompiles.as_map_mut().insert(Precompile::new(
        TARGET,
        PrecompileId::custom("commonware_test_extension"),
        |host, message, gas| {
            gas.spend(1)?;
            host.state_mut().storage_slot(&READ, U256::ONE)?;

            // One signed byte asks the contract to scan a range of unlisted slots.
            if let &[count] = host.message_input(message) {
                SCANS.fetch_add(1, Ordering::Relaxed);
                for slot in 3..3 + u16::from(count) {
                    gas.spend(1)?;
                    host.state_mut().storage_slot(&READ, U256::from(slot))?;
                }
            }

            // The first handoff requests a paid halt after the storage read.
            if host.message_input(message).get(32) == Some(&0xff) {
                gas.spend(u64::MAX)?;
            }
            Ok(PrecompileOutput::new(bytes!("da")))
        },
    ));
}

const EXTENSION: Extension = Extension {
    id: B256::repeat_byte(1),
    decode,
    configure,
};

fn raw(gas_limit: u64, storage_keys: Vec<B256>) -> Vec<u8> {
    sign(&key(), 0, gas_limit, storage_keys, Bytes::new())
}

fn sign(
    key: &falcon::PrivateKey<FnDsa512>,
    nonce: u64,
    gas_limit: u64,
    storage_keys: Vec<B256>,
    input: Bytes,
) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id: DEFAULT_CHAIN_ID,
        nonce,
        input,
        gas_limit,
        max_fee_per_gas: u128::from(BASE_FEE + TIP),
        max_priority_fee_per_gas: u128::from(TIP),
        to: TxKind::Call(TARGET),
        access_list: AccessList(vec![AccessListItem {
            address: READ,
            storage_keys,
        }]),
        ..Default::default()
    };
    let mut wire = vec![TYPE];
    tx.encode(&mut wire);
    let signed = key.sign(DOMAIN, keccak256(&wire).as_slice());
    wire.extend_from_slice(key.public_key().as_ref());
    wire.extend_from_slice(signed.as_ref());
    wire
}

fn decoded(wire: &[u8]) -> Recovered<CwTxEnvelope> {
    let (tx, sender) = EXTENSION.decode_custom(wire, DEFAULT_CHAIN_ID).unwrap();
    Recovered::new_unchecked(tx, sender)
}

fn block(extension: Option<Extension>) -> BlockEnv<CwEvmTypes> {
    BlockEnv::<CwEvmTypes> {
        ext: CwBlockEnv {
            extension,
            ..Default::default()
        },
        basefee: U256::from(BASE_FEE),
        gas_limit: U256::from(1_000_000),
        ..Default::default()
    }
}

fn database() -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(&READ, AccountInfo::default().with_nonce(1));
    db.insert_account_storage(&READ, &U256::from(2), &active_key());
    db.insert_account_info(
        &SENDER,
        AccountInfo::default().with_balance(U256::from(BALANCE)),
    );
    db
}

#[test]
fn custom_wire_requires_exact_type_chain_and_framing() {
    let mut wire = raw(GAS, vec![]);
    assert!(EXTENSION.decode_custom(&wire, DEFAULT_CHAIN_ID).is_ok());
    assert!(
        EXTENSION
            .decode_custom(&wire, DEFAULT_CHAIN_ID + 1)
            .is_err()
    );
    wire.push(0);
    assert!(EXTENSION.decode_custom(&wire, DEFAULT_CHAIN_ID).is_err());
    wire.truncate(wire.len() - 1);
    assert!(
        EXTENSION
            .decode_custom(&wire[..wire.len() - 1], DEFAULT_CHAIN_ID)
            .is_err()
    );

    // The outer decoder owns framing even if the host callback accepts the bytes.
    let permissive = Extension {
        decode: |input, chain_id| {
            *input = &[];
            decode(&mut &raw(GAS, vec![])[..], chain_id)
        },
        ..EXTENSION
    };
    assert!(permissive.decode_custom(&[TYPE], DEFAULT_CHAIN_ID).is_ok());
    for ty in [0, 1, 2, 3, 4, 0x7a, 0x7f, 0x80, 0xc0] {
        assert!(permissive.decode_custom(&[ty], DEFAULT_CHAIN_ID).is_err());
    }
    assert!(permissive.decode_custom(&[], DEFAULT_CHAIN_ID).is_err());
    assert!(
        permissive
            .decode_custom(&vec![TYPE; MAX_TX_BYTES + 1], DEFAULT_CHAIN_ID)
            .is_err()
    );
}

#[test]
fn installed_handler_pays_the_wire_floor_with_optional_hints() {
    let execution_slot = B256::with_last_byte(1);
    let preparation_slot = B256::with_last_byte(2);
    let slots = vec![execution_slot, preparation_slot];
    let wire = raw(GAS, slots.clone());
    let paid = decoded(&wire);
    assert_eq!(
        paid.inner().effective_gas_price(Some(BASE_FEE)),
        u128::from(BASE_FEE + TIP)
    );
    assert!(paid.inner().as_custom::<TxEip1559>().is_none());

    // Dispatch is unavailable until this revision is active.
    let mut inactive = build_evm(DEFAULT_CHAIN_ID, block(None), database(), []);
    assert_eq!(
        inactive.validate_tx(&paid),
        Err(HandlerError::UnsupportedTransactionType(TYPE))
    );
    assert_eq!(
        inactive.transact(&paid).unwrap_err(),
        HandlerError::UnsupportedTransactionType(TYPE)
    );
    let other = Extension {
        id: B256::repeat_byte(2),
        ..EXTENSION
    };
    let mut changed = build_evm(DEFAULT_CHAIN_ID, block(Some(other)), database(), []);
    assert_eq!(
        changed.validate_tx(&paid),
        Err(HandlerError::UnsupportedTransactionType(TYPE))
    );

    // Insufficient gas fails before preparation.
    let mut active = build_evm(DEFAULT_CHAIN_ID, block(Some(EXTENSION)), database(), []);
    let underpriced = decoded(&raw(30_000, slots));
    assert!(matches!(
        active.validate_tx(&underpriced),
        Err(HandlerError::GasLimitBelowFloor { .. })
    ));
    assert!(matches!(
        active.transact(&underpriced),
        Err(HandlerError::GasLimitBelowFloor { .. })
    ));

    // Either the authorization word or the execution word can be omitted.
    for slot in [execution_slot, preparation_slot] {
        let partial = decoded(&raw(GAS, vec![slot]));
        active.validate_tx(&partial).unwrap();
        let execution = active.transact(&partial).unwrap();
        assert!(execution.result().is_success());
        assert_eq!(execution.result().output, bytes!("da"));
        assert!(execution.result().tx_gas_used() < GAS);
    }

    // The receipt, fee debit, tip and output all come from the installed handler.
    active.validate_tx(&paid).unwrap();
    let result = active.transact(&paid).unwrap().commit();
    let gas = wire.len() as u64 * DATA_FLOOR_PER_BYTE;
    assert_eq!(result.output, bytes!("da"));
    assert_eq!(result.tx_gas_used(), gas);
    assert_eq!(result.ext.priority_fee, U256::from(gas * TIP));
    let sender = active
        .state_mut()
        .account_info_untracked(&SENDER)
        .unwrap()
        .unwrap();
    assert_eq!(sender.balance, U256::from(BALANCE - gas * (BASE_FEE + TIP)));
    assert_eq!(sender.nonce, 1);
}

#[test]
fn handler_that_skips_wire_floor_cannot_commit() {
    let extension = Extension {
        configure: |registry, _| {
            registry.register(
                TYPE,
                extract,
                registry::handler(
                    eip1559::prepare_with_hooks::<CwEvmTypes, DefaultTxHandlerHooks>,
                    eip1559::execute_prepared::<CwEvmTypes, DefaultTxHandlerHooks>,
                ),
            );
        },
        ..EXTENSION
    };
    let mut evm = build_evm(DEFAULT_CHAIN_ID, block(Some(extension)), database(), []);
    let tx = decoded(&raw(GAS, vec![]));
    assert!(matches!(evm.transact(&tx), Err(HandlerError::Fatal(_))));
    let sender = evm
        .state_mut()
        .account_info_untracked(&SENDER)
        .unwrap()
        .unwrap();
    assert_eq!(sender.nonce, 0);
    assert_eq!(sender.balance, U256::from(BALANCE));
}

#[test]
fn native_accounts_are_selected_by_the_host_revision() {
    // Install both transaction types through the public registry.
    let combined = Extension {
        id: B256::repeat_byte(9),
        decode: |raw, chain| {
            if raw.first() == Some(&TX_AA_NATIVE_TYPE) {
                (NATIVE_AA.decode)(raw, chain)
            } else {
                decode(raw, chain)
            }
        },
        configure: |registry, precompiles| {
            (NATIVE_AA.configure)(registry, precompiles);
            configure(registry, precompiles);
        },
    };
    let wallet = Wallet::native(&Secret::new([11; 32]), DEFAULT_CHAIN_ID);
    let mut db = database();
    db.insert_account_info(
        &wallet.address(),
        AccountInfo::default().with_balance(U256::from(10_000_000)),
    );
    db.insert_account_info(
        &ACCOUNT_MANAGER_ADDRESS,
        AccountInfo::default().with_nonce(1),
    );
    let env = block(Some(combined));
    let mut vm = build_evm(DEFAULT_CHAIN_ID, env, db, []);

    // Both handlers reach the same custom precompile and pay for the call.
    let recover = |wire: &[u8]| {
        let (tx, sender) = combined.decode_custom(wire, DEFAULT_CHAIN_ID).unwrap();
        Recovered::new_unchecked(tx, sender)
    };
    let regular = recover(&raw(GAS, vec![B256::with_last_byte(1)]));
    assert_eq!(vm.transact(&regular).unwrap().commit().output, bytes!("da"));
    let opening = wallet
        .payment(
            TxAaNative {
                chain_id: DEFAULT_CHAIN_ID,
                sender: wallet.address(),
                auth_mode: AaAuthMode::BootstrapPq as u8,
                nonce_key: 0,
                nonce: 0,
                max_priority_fee_per_gas: TIP.into(),
                max_fee_per_gas: (BASE_FEE + TIP).into(),
                gas_limit: 500_000,
                to: TxKind::Call(TARGET),
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: regular.inner().access_list().unwrap().clone(),
                access_mode: 0,
                bootstrap_spec: Bytes::new(),
                signers: Vec::new(),
            },
            1,
            0,
            |_| true,
        )
        .unwrap();
    let native = recover(&opening.encode_2718());
    assert!(vm.precompiles().contains(&ACCOUNT_MANAGER_ADDRESS));
    assert!(vm.precompiles().contains(&TARGET));
    let mut forged = opening.clone();
    forged.value += U256::ONE;
    assert!(vm.validate_tx(&recover(&forged.encode_2718())).is_err());
    let result = vm.transact(&native).unwrap().commit();
    assert_eq!(result.output, bytes!("da"));
    assert_eq!(result.ext.new_key_blobs.len(), 1);
    assert_eq!(
        vm.read_account_info(&wallet.address())
            .unwrap()
            .unwrap()
            .nonce,
        1
    );

    // The same bytes cannot use the cached envelope under another revision.
    for selected in [None, Some(EXTENSION), Some(NATIVE_AA)] {
        let env = block(selected);
        let mut other = build_evm(DEFAULT_CHAIN_ID, env, database(), []);
        assert_eq!(
            other.precompiles().contains(&ACCOUNT_MANAGER_ADDRESS),
            selected == Some(NATIVE_AA)
        );
        assert_eq!(
            other.validate_tx(&native),
            Err(HandlerError::UnsupportedTransactionType(TX_AA_NATIVE_TYPE))
        );
    }
}

fn rules() -> Fork {
    Fork {
        base_fee: BaseFee::Eip1559 { minimum: BASE_FEE },
        extension: Some(EXTENSION),
        ..Fork::default()
    }
}

fn pool() -> Mempool {
    Mempool::with_rules(MempoolConfig::default(), DEFAULT_CHAIN_ID, rules())
}

fn allocation(funds: u64, active: U256) -> BTreeMap<Address, GenesisAccount> {
    BTreeMap::from([
        (
            SENDER,
            GenesisAccount {
                balance: U256::from(funds),
                ..Default::default()
            },
        ),
        (
            READ,
            GenesisAccount {
                nonce: 1,
                storage: BTreeMap::from([(U256::from(2), active)]),
                ..Default::default()
            },
        ),
    ])
}

fn snapshot(funds: u64, active: U256) -> PreloadedDb {
    PreloadedDb::from_genesis_alloc(&allocation(funds, active), Default::default())
}

#[test]
fn custom_witnesses_gate_admission_and_recheck_the_live_owner() {
    deterministic::Runner::default().start(|_| async move {
        // Keep the public key and signature intact and change one signed slot.
        let good = raw(GAS, vec![B256::with_last_byte(1)]);
        let mut forged = raw(GAS, vec![B256::with_last_byte(3)]);
        let offset = good.len() - falcon::Signature::<FnDsa512>::SIZE;
        assert_eq!(good.len(), forged.len());
        forged[offset..].copy_from_slice(&good[offset..]);
        let pool = pool();
        let state = snapshot(BALANCE, active_key());
        let outcomes = pool.submit_batch_with_db(
            &[forged.clone().into(), good.clone().into()],
            &state,
            0,
            &Sequential,
        );
        assert!(matches!(
            outcomes[0],
            Err(MempoolError::InvalidSignature(_))
        ));
        assert_eq!(outcomes[1], Ok(keccak256(&good)));
        assert_eq!(pool.pending_nonce(SENDER, 0), Some(1));

        // The same speculative execution can finish its call before the batch
        // verifier vetoes the block. No detached effects reach the database.
        let mut vm = build_evm(DEFAULT_CHAIN_ID, block(Some(EXTENSION)), database(), []);
        let mut batch = Batch::new(&Sequential);
        let detached = batch.transact(&mut vm, &decoded(&forged), &[]).unwrap();
        assert!(detached.result.is_success());
        assert!(batch.finish().await.is_err());

        // A new registry value invalidates the old owner's authorization
        // even when its cryptographic verification was cached locally.
        let tx = decoded(&good);
        let checks = Check::prepare(&mut vm, &tx).unwrap();
        let verified = Check::authenticate(checks)
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .unwrap();
        assert_eq!(verified.len(), 1);
        let mut changed = database();
        changed.insert_account_storage(&READ, &U256::from(2), &U256::from(11));
        let mut vm = build_evm(DEFAULT_CHAIN_ID, block(Some(EXTENSION)), changed, []);
        let mut batch = Batch::new(&Sequential);
        assert!(batch.transact(&mut vm, &tx, &verified).is_err());
        assert_eq!(vm.read_account_info(&SENDER).unwrap().unwrap().nonce, 0);
        batch.finish().await.unwrap();
    });
}

fn handoff(
    from: &falcon::PrivateKey<FnDsa512>,
    to: &falcon::PrivateKey<FnDsa512>,
    nonce: u64,
) -> Bytes {
    let mut input = keccak256(to.public_key().as_ref()).to_vec();
    if nonce == 0 {
        input.push(0xff);
    }
    Bytes::from(sign(from, nonce, GAS, vec![], input.into()))
}

#[test]
fn an_applied_handoff_releases_its_reservation_before_the_next_bid() {
    let [a, b, c] = [99, 100, 101].map(falcon::PrivateKey::<FnDsa512>::from_seed);
    let pool = pool();
    let cost = GAS * (BASE_FEE + TIP);
    let first = handoff(&a, &b, 0);
    let second = handoff(&b, &c, 1);
    let before = snapshot(2 * cost, active_key());
    pool.submit_raw_tx_with_db(first.clone(), &before, 0)
        .unwrap();

    // The first call halted after changing the owner and spending its gas.
    // The host's new applied view has exactly enough left for B's bid.
    let mut alloc = allocation(cost, keccak256(b.public_key().as_ref()).into());
    alloc.get_mut(&SENDER).unwrap().nonce = 1;
    let after = PreloadedDb::from_genesis_alloc(&alloc, Default::default());
    let parent = Header {
        number: 1,
        gas_limit: rules().block_gas_limit,
        base_fee_per_gas: Some(BASE_FEE),
        gas_used: GAS,
        ..Default::default()
    };
    assert_eq!(
        pool.submit_raw_tx_with_db_at(second.clone(), &after, &parent, rules().id()),
        Err(MempoolError::InsufficientFunds),
    );
    assert!(pool.get_tx(keccak256(&first)).is_some());

    // Only the applied view can release the earlier reservation.
    assert_eq!(
        pool.submit_raw_tx_with_db(second.clone(), &after, 0),
        Ok(keccak256(&second))
    );
    assert!(pool.get_tx(keccak256(&first)).is_none());
    assert_eq!(pool.status(), (1, second.len() as u64));
}

#[test]
fn ordinary_calls_use_the_owner_from_the_nonce_prefix() {
    let [a, b] = [99, 100].map(falcon::PrivateKey::<FnDsa512>::from_seed);
    let state = snapshot(BALANCE, active_key());
    let pool = pool();
    let call = |key| {
        Bytes::from(sign(
            key,
            1,
            GAS,
            vec![B256::with_last_byte(1)],
            Bytes::new(),
        ))
    };

    // Only the first call changes the key. The second must still consult it.
    //
    //   nonce       0           1
    //   owner   A -----> B   B -----> B
    let first = handoff(&a, &b, 0);
    pool.submit_raw_tx_with_db(first, &state, 0).unwrap();
    assert!(pool.submit_raw_tx_with_db(call(&a), &state, 0).is_err());
    let second = call(&b);
    assert_eq!(
        pool.submit_raw_tx_with_db(second.clone(), &state, 0),
        Ok(keccak256(&second))
    );
}

#[test]
fn pending_falcon_handoffs_require_an_unbroken_funded_prefix() {
    deterministic::Runner::default().start(|_| async move {
        // The first call exhausts its gas. The authenticated key change
        // still takes effect before the call, just like the account nonce.
        //
        //   nonce    signer    successor     call
        //     0        A          B          halt
        //     1        B          C          success
        //     2        C          A          success
        let [a, b, c] = [99, 100, 101].map(falcon::PrivateKey::<FnDsa512>::from_seed);
        let chain = [handoff(&a, &b, 0), handoff(&b, &c, 1), handoff(&c, &a, 2)];
        let state = snapshot(BALANCE, active_key());
        let hashes = chain.each_ref().map(keccak256);

        // A different opening with a valid signature over a different successor
        // cannot reserve funds or authorize the following transaction.
        let mut bad = chain.clone();
        let different = handoff(&a, &c, 0);
        let end = different.len() - falcon::Signature::<FnDsa512>::SIZE;
        let mut forged = chain[0].to_vec();
        forged[end..].copy_from_slice(&different[end..]);
        bad[0] = forged.into();
        let empty = pool();
        let results = empty.submit_batch_with_db(&bad, &state, 0, &Sequential);
        assert!(matches!(results[0], Err(MempoolError::InvalidSignature(_))));
        assert!(results.iter().all(Result::is_err));
        assert_eq!(empty.status(), (0, 0));

        // Verify a contiguous batch and then remove its middle dependency.
        let queued = pool();
        assert_eq!(
            queued.submit_batch_with_db(&chain, &state, 0, &Sequential),
            hashes.map(Ok)
        );
        queued.evict_hashes(&[hashes[1]]);
        assert_eq!(queued.status(), (1, chain[0].len() as u64));
        assert!(
            queued
                .submit_raw_tx_with_db(chain[2].clone(), &state, 0)
                .is_err()
        );

        // The new parent invalidates A's pending change. Its signature cannot
        // be used to project B over C, even though the nonce still matches.
        let rotated = snapshot(BALANCE, keccak256(c.public_key().as_ref()).into());
        assert!(
            queued
                .submit_raw_tx_with_db(chain[1].clone(), &rotated, 0)
                .is_err()
        );
        let fresh = handoff(&c, &b, 0);
        assert_eq!(
            queued.submit_raw_tx_with_db(fresh.clone(), &rotated, 0),
            Ok(keccak256(&fresh))
        );
        assert!(queued.get_tx(hashes[0]).is_none());
        assert_eq!(
            queued.submit_raw_tx_with_db(chain[1].clone(), &rotated, 0),
            Ok(hashes[1])
        );

        // Projection never credits balance. A failed aggregate reservation
        // leaves just the prefix the real account can afford.
        let budget = snapshot(GAS * (BASE_FEE + TIP) * 2, active_key());
        let limited = pool();
        assert_eq!(
            limited.submit_batch_with_db(&chain, &budget, 0, &Sequential),
            [
                Ok(hashes[0]),
                Ok(hashes[1]),
                Err(MempoolError::InsufficientFunds)
            ]
        );
        assert_eq!(limited.pending_nonce(SENDER, 0), Some(2));

        // Actual execution on the parent reproduces every predicted owner.
        let mut vm = build_evm(DEFAULT_CHAIN_ID, block(Some(EXTENSION)), database(), []);
        for (nonce, wire) in chain.iter().enumerate() {
            let result = vm.transact(&decoded(wire)).unwrap().commit();
            assert_eq!(result.is_success(), nonce != 0);
        }
        assert_eq!(vm.read_account_info(&SENDER).unwrap().unwrap().nonce, 3);
        assert_eq!(
            vm.state_mut()
                .storage_slot(&READ, U256::from(2))
                .unwrap()
                .current(),
            active_key()
        );
    });
}

#[test]
fn validators_replay_a_custom_handoff_from_a_pending_parent() {
    deterministic::Runner::default().start(|context| async move {
        // Install genesis in the first speculative block. Admission must now
        // fetch the extension's authorization word from its QMDB snapshot.
        let config = EvmConfig {
            forks: Forks::new(rules()).unwrap(),
            genesis_alloc: allocation(BALANCE, active_key()),
            ..Default::default()
        };
        let built = configured_proposer(&context, config).await;
        let mut app = built.application;
        let genesis = Digested::compute(app.genesis().await, &Sequential).await;
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let node = NodeHandle::new(
            built.mempool,
            built.finalized_height,
            StateReader::new(
                Arc::new(Mutex::new(Some(db.readers()))),
                genesis.inner().eth_hash(),
            ),
        );
        let parent = build_next(
            &context,
            &app,
            &genesis,
            Databases::new_batches(&db.readers()).await.unwrap(),
        )
        .await;

        // The first authorization survives a paid halt. B signs against
        // that change before the block that contains it has even been built.
        let [a, b, c] = [99, 100, 101].map(falcon::PrivateKey::<FnDsa512>::from_seed);
        let signed = [handoff(&a, &b, 0), handoff(&b, &c, 1)];
        for raw in &signed {
            assert_eq!(node.submit_raw_tx(raw.clone()).await, Ok(keccak256(raw)));
        }
        assert_eq!(node.finalized_height(), 0);
        let proposed = build_next(
            &context,
            &app,
            &parent.block,
            Databases::fork_batches(&parent.merkleized),
        )
        .await;
        assert_eq!(proposed.block.inner().transactions, signed);

        // Replay takes the original bytes and the same parent. Check the
        // resulting owner and nonce independently of the leader's queue.
        let replayed = Box::pin(app.process(
            (
                context.child("replay"),
                proposed.block.inner().context.clone(),
            ),
            ancestry::from_iter([proposed.block, parent.block]),
            Databases::fork_batches(&parent.merkleized),
            Finality::Candidate,
        ))
        .await
        .unwrap()
        .unwrap();
        let (accounts, storage, _) = Databases::fork_batches(&replayed);
        let sender = accounts.get(&account_key(SENDER)).await.unwrap().unwrap();
        assert_eq!(sender.nonce, 2);
        let hash = storage
            .get(&storage_db_key(READ, U256::from(2)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            storage_value_u256(&hash),
            U256::from_be_bytes(keccak256(c.public_key().as_ref()).0)
        );
    });
}

#[test]
fn supplemental_reads_limit_packing_and_preload_the_next_block() {
    deterministic::Runner::default().start(|context| async move {
        // Both gas reservations fit. The scan needs enough additional bytes
        // that it can fit only in the following block.
        let rules = Fork { block_gas_limit: 2 * GAS, base_fee: BaseFee::Fixed(BASE_FEE), ..rules() };
        let config = EvmConfig {
            forks: Forks::new(rules).unwrap(),
            genesis_alloc: allocation(BALANCE, active_key()),
            state_cache_bytes: 0,
            ..Default::default()
        };
        let built = configured_proposer(&context, config.clone()).await;
        let mut app = built.application;
        let genesis = Digested::compute(app.genesis().await, &Sequential).await;
        let db = Databases::init(context.child("db"), built.db_config, None).await;
        let parent = build_next(
            &context,
            &app,
            &genesis,
            Databases::new_batches(&db.readers()).await.unwrap(),
        ).await;
        let send = |nonce, input| Bytes::from(sign(
            &key(), nonce, GAS, vec![B256::with_last_byte(1)], input,
        ));
        let first = send(0, Bytes::new());
        let scan = send(1, bytes!("50"));
        let state = snapshot(BALANCE, active_key());

        // The standalone executor can build a prefix, but a validator
        // replaying both calls must reject the oversized result.
        let candidates = [(first.clone(), SENDER), (scan.clone(), SENDER)];
        let execute = |proposing| execute_sequential(
            DEFAULT_CHAIN_ID, app.staking(), rules.fee_policy, &state, 1, B256::ZERO,
            1, rules.block_gas_limit, BASE_FEE, Address::ZERO, rules.environment(0),
            &candidates, proposing, |wire, _| Ok(decoded(wire)),
        );
        let packed = execute(true).unwrap();
        assert_eq!(packed.included_raws.len(), 1);
        assert_eq!(packed.included_raws[0], first);
        assert!(packed.supplemental.is_empty());
        assert!(packed.rejected_hashes.is_empty());
        assert!(matches!(execute(false), Err(ExecutionError::Invalid(ref reason)) if reason == "block body exceeds byte budget"));

        // Build the same proposal from actual mempool bids.
        for raw in [&first, &scan] {
            built.mempool.submit_raw_tx_with_db_at(raw.clone(), &state, &genesis.inner().header, genesis.inner().next_fork).unwrap();
        }

        // No scan effect or hint leaks from the overflowing candidate.
        let prefix = build_next(
            &context, &app, &parent.block, Databases::fork_batches(&parent.merkleized),
        ).await;
        assert_eq!(prefix.block.inner().transactions, [first.clone()]);
        assert!(prefix.block.inner().supplemental.is_empty());
        let full = build_next(
            &context, &app, &prefix.block, Databases::fork_batches(&prefix.merkleized),
        ).await;
        let block = full.block.inner();
        assert_eq!(block.transactions, [scan.clone()]);
        assert_eq!(block.supplemental, AccessList(vec![AccessListItem {
            address: READ,
            storage_keys: (3..83).map(B256::with_last_byte).collect(),
        }]));
        let limit = rules.block_gas_limit as usize / DATA_FLOOR_PER_BYTE as usize;
        let keys = alloy_rlp::encode(&block.supplemental).as_slice().encode_size();
        assert!(first.len() + scan.len() <= limit);
        assert!(scan.len() + keys <= limit);
        assert!(first.len() + scan.len() + keys > limit);

        // Without the list the cold interpreter stalls, then repeats the scan.
        // With it the verifier reaches all 80 slots in one invocation.
        let mut follower = configured_proposer(&context.child("replica"), config).await.application;
        for omit in [true, false] {
            let mut candidate = block.clone();
            if omit {
                candidate.supplemental = AccessList::default();
            }
            let candidate = Digested::compute(candidate, &Sequential).await;
            let before = SCANS.load(Ordering::Relaxed);
            let result = Box::pin(follower.process(
                (context.child("verify"), block.context.clone()),
                ancestry::from_iter([candidate, prefix.block.clone()]),
                Databases::fork_batches(&prefix.merkleized),
                Finality::Candidate,
            )).await;
            let scans = SCANS.load(Ordering::Relaxed) - before;
            if omit {
                assert!(matches!(result, Err(ExecutionError::Invalid(ref reason)) if reason == "supplemental access list mismatch"));
                assert!(scans > 1);
            } else {
                assert!(result.unwrap().is_some());
                assert_eq!(scans, 1);
            }
        }
    });
}

#[test]
fn a_replacement_cannot_break_an_already_signed_handoff() {
    // A signs two calls. Only the second one changes the owner.
    //
    //   accepted    A -> A     A -> C
    //   conflict    A -> B     A -> C
    let [a, b, c] = [99, 100, 101].map(falcon::PrivateKey::<FnDsa512>::from_seed);
    let state = snapshot(BALANCE, active_key());
    let bids = [
        Bytes::from(raw(GAS, vec![B256::with_last_byte(1)])),
        handoff(&a, &c, 1),
    ];
    let pool = Mempool::with_rules(
        MempoolConfig {
            replacement_bump_percent: 0,
            ..Default::default()
        },
        DEFAULT_CHAIN_ID,
        rules(),
    );
    for bid in &bids {
        pool.submit_raw_tx_with_db(bid.clone(), &state, 0).unwrap();
    }

    // The replacement passes the configured fee rule. Changing the owner
    // at nonce zero would leave an impossible authorization at nonce one.
    let other = handoff(&a, &b, 0);
    assert_eq!(
        pool.submit_raw_tx_with_db(other.clone(), &state, 0),
        Err(MempoolError::InvalidNonce)
    );
    assert!(bids.iter().all(|bid| pool.get_tx(keccak256(bid)).is_some()));
    pool.evict_hashes(&[keccak256(&bids[1])]);
    assert_eq!(
        pool.submit_raw_tx_with_db(other.clone(), &state, 0),
        Ok(keccak256(&other))
    );
}

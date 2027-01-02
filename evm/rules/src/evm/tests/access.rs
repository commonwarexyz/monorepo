//! Access hints affect gas and leave the call free to discover state.

use super::registered;
use crate::{
    ACCOUNT_MANAGER_ADDRESS, AaAuthMode, AaSignerWitness, CwBlockEnv, CwEvmTypes, CwTxEnvelope,
    DEFAULT_CHAIN_ID, IAccountManager, KeyType, TxAaNative, TxAuthRole,
    aa::{
        self,
        wots::{self, wallet::Wallet},
    },
    build_evm,
};
use alloy_consensus::{TxEip1559, transaction::Recovered};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Bytes, FixedBytes, TxKind, U256, bytes, keccak256};
use alloy_sol_types::SolCall as _;
use commonware_cryptography::Secret;
use evm2::{
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{AccountInfo, Bal, BalError, InMemoryDB},
    registry::HandlerError,
};
use std::sync::Arc;

fn funded(sender: Address) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &sender,
        AccountInfo::default().with_balance(U256::from(10u64.pow(18))),
    );
    db
}

fn deploy(db: &mut InMemoryDB, address: Address, code: Bytes) {
    db.insert_account_info(
        &address,
        AccountInfo::new(
            U256::ZERO,
            1,
            keccak256(&code),
            Some(Bytecode::new_legacy(code)),
        ),
    );
}

fn block(state_gas_per_byte: u16) -> BlockEnv<CwEvmTypes> {
    BlockEnv::<CwEvmTypes> {
        ext: CwBlockEnv {
            state_gas_per_byte,
            ..Default::default()
        },
        basefee: U256::from(7),
        gas_limit: U256::from(1_000_000),
        ..Default::default()
    }
}

#[test]
fn direct_storage_hints_waive_one_address_charge() {
    let sender = Address::repeat_byte(17);
    let target = Address::repeat_byte(18);
    let other = Address::repeat_byte(19);
    let list = |address, keys: &[u8]| AccessListItem {
        address,
        storage_keys: keys.iter().copied().map(B256::with_last_byte).collect(),
    };

    // Read slot zero twice and write three fresh slots. The writes keep
    // execution above the byte floor for every list in this test.
    let mut db = funded(sender);
    deploy(
        &mut db,
        target,
        bytes!("5f54505f545060016001556001600255600160035500"),
    );
    let sign = registered(&mut db, sender);
    for price in [0, crate::evm::STATE_GAS_PER_BYTE] {
        let charge = |items| {
            let mut evm = build_evm(DEFAULT_CHAIN_ID, block(price), db.clone(), []);
            let tx = sign(TxEip1559 {
                chain_id: DEFAULT_CHAIN_ID,
                to: TxKind::Call(target),
                gas_limit: 700_000,
                max_fee_per_gas: 20,
                max_priority_fee_per_gas: 2,
                access_list: AccessList(items),
                ..Default::default()
            });

            // Isolate the hint price from differences in signature byte costs.
            let witness = &tx.inner().as_aa_native().unwrap().signers[0].signature;
            let bytes = witness
                .iter()
                .map(|&b| if b == 0 { 4 } else { 16 })
                .sum::<u64>();
            evm.validate_tx(&tx).unwrap();
            let before = evm.read_account_info(&sender).unwrap().unwrap().balance;
            let result = evm.transact(&tx).unwrap().commit();
            assert!(result.is_success());
            let gas = result.tx_gas_used();
            let after = evm.read_account_info(&sender).unwrap().unwrap().balance;
            assert_eq!(before - after, U256::from(gas * 9));
            assert_eq!(result.ext.priority_fee, U256::from(gas * 2));
            gas - bytes
        };

        // Only the first touch of each distinct slot can save gas.
        let base = charge(vec![]);
        assert_eq!(charge(vec![list(target, &[0])]), base - 100);
        assert_eq!(charge(vec![list(target, &[1])]), base - 200);
        assert_eq!(charge(vec![list(target, &[0, 1])]), base - 300);
        assert_eq!(charge(vec![list(target, &[0, 0])]), base - 100 + 1_900);
        assert_eq!(charge(vec![list(target, &[4])]), base + 1_900);
        assert_eq!(charge(vec![list(target, &[])]), base + 2_400);
        assert_eq!(charge(vec![list(other, &[0])]), base + 2_400 + 1_900);
        assert_eq!(
            charge(vec![list(other, &[]), list(target, &[0])]),
            base + 2_400 - 100
        );
        assert_eq!(
            charge(vec![list(target, &[0]), list(target, &[1])]),
            base - 300 + 2_400
        );
    }
}

#[test]
fn partial_hints_allow_cached_reads_and_nested_reverts() {
    // A stores the call value and logs before reading slot one. B reads
    // another account and reverts. C writes and logs before calling B.
    let sender = Address::repeat_byte(17);
    let a = Address::repeat_byte(18);
    let b = Address::with_last_byte(0x47);
    let c = Address::repeat_byte(20);
    let other = Address::with_last_byte(0x48);
    let mut db = funded(sender);
    for (address, code) in [
        (a, bytes!("345f555f5fa060015400")),
        (b, bytes!("6048315f5ffd")),
        (c, bytes!("60015f555f5fa05f5f5f5f5f60475af15000")),
    ] {
        deploy(&mut db, address, code);
    }
    let sign = registered(&mut db, sender);
    let mut evm = build_evm(DEFAULT_CHAIN_ID, block(5), db, []);
    let call = |nonce, target, items| {
        let tx = TxEip1559 {
            chain_id: DEFAULT_CHAIN_ID,
            nonce,
            to: TxKind::Call(target),
            gas_limit: 120_000,
            value: U256::from(nonce + 1),
            max_fee_per_gas: 20,
            max_priority_fee_per_gas: 2,
            access_list: AccessList(items),
            ..Default::default()
        };
        sign(tx)
    };
    let slot = |address, n| AccessListItem {
        address,
        storage_keys: vec![B256::with_last_byte(n)],
    };

    // The two entries for A form a union for one transaction only.
    let complete = call(0, a, vec![slot(a, 0), slot(a, 1)]);
    let result = evm.transact(&complete).unwrap().commit();
    assert!(result.is_success());
    assert_eq!(result.logs.len(), 1);
    assert_eq!(result.state_gas_spent(), 64 * 5);

    // Omitted slots are accessible even when the account is already cached.
    let mut balance = evm.read_account_info(&sender).unwrap().unwrap().balance;
    for (nonce, target, list) in [
        (1, a, vec![slot(a, 0)]),
        (2, a, vec![slot(a, 1)]),
        (3, b, vec![]),
        (
            4,
            c,
            vec![
                slot(c, 0),
                AccessListItem {
                    address: b,
                    storage_keys: vec![],
                },
            ],
        ),
    ] {
        let partial = call(nonce, target, list);
        evm.validate_tx(&partial).unwrap();
        let result = evm.transact(&partial).unwrap().commit();
        assert_eq!(result.is_revert(), target == b);
        assert_eq!(result.is_success(), target != b);
        let charged = result.tx_gas_used();
        assert!(charged < 120_000);
        assert_eq!(result.ext.priority_fee, U256::from(charged * 2));
        assert_eq!(result.logs.len(), usize::from(target != b));
        balance -= U256::from(charged * 9);
        if result.is_success() {
            balance -= U256::from(nonce + 1);
        }
        let payer = evm.read_account_info(&sender).unwrap().unwrap();
        assert_eq!(payer.balance, balance);
        assert_eq!(payer.nonce, nonce + 1);
        assert!(evm.state().bal().is_none());
        assert!(evm.frame_checkpoint().is_none());
        assert!(matches!(
            evm.transact(&partial),
            Err(HandlerError::InvalidNonce { .. })
        ));
    }

    // A committed three writes. C retained its own write across B's revert.
    for (address, balance, slot) in [(a, 6u64, 3u64), (b, 0, 0), (c, 5, 1)] {
        assert_eq!(
            evm.read_account_info(&address).unwrap().unwrap().balance,
            U256::from(balance)
        );
        assert_eq!(
            evm.state_mut()
                .read_committed_storage(&address, &U256::ZERO)
                .unwrap(),
            U256::from(slot)
        );
    }

    // Providing the missing address leaves B's revert intact.
    let listed = call(
        5,
        b,
        vec![AccessListItem {
            address: other,
            storage_keys: vec![],
        }],
    );
    let result = evm.transact(&listed).unwrap().commit();
    assert!(result.is_revert());
    assert!(result.tx_gas_used() < 120_000);
    assert!(
        evm.transact(&call(6, other, vec![]))
            .unwrap()
            .commit()
            .is_success()
    );
}

#[test]
fn parent_read_errors_propagate_with_or_without_a_hint() {
    // The parent has its own read list and cannot supply the declared slot.
    let sender = Address::repeat_byte(17);
    let target = Address::repeat_byte(18);
    let mut db = funded(sender);
    deploy(&mut db, target, bytes!("5f5400"));
    let signed = registered(&mut db, sender);
    let mut parent = Bal::new();
    parent.accounts.entry(sender).or_default();
    parent.accounts.entry(target).or_default();
    parent
        .accounts
        .entry(ACCOUNT_MANAGER_ADDRESS)
        .or_default()
        .storage
        .update_reads(
            [
                aa::slot_account_meta(sender),
                aa::slot_key_meta(sender, 1),
                aa::slot_key_id(sender, 1),
            ]
            .into_iter(),
        );
    db.bal_context.set_bal(Arc::new(parent));
    let mut evm = build_evm(DEFAULT_CHAIN_ID, block(0), db, []);
    let tx = TxEip1559 {
        chain_id: DEFAULT_CHAIN_ID,
        to: TxKind::Call(target),
        gas_limit: 80_000,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 3,
        access_list: AccessList(vec![AccessListItem {
            address: target,
            storage_keys: vec![B256::ZERO],
        }]),
        ..Default::default()
    };
    let original = evm.read_account_info(&sender).unwrap();
    let error = evm.transact(&signed(tx.clone())).unwrap_err();
    let HandlerError::Database(error) = error else {
        panic!("{error}")
    };
    assert_eq!(
        error.downcast_ref(),
        Some(&BalError::SlotNotFound {
            address: target,
            slot: U256::ZERO
        })
    );
    assert_eq!(evm.read_account_info(&sender).unwrap(), original);
    assert!(evm.state().bal().is_none());

    // The parent still sees the same read if the caller omitted its hint.
    let omitted = signed(TxEip1559 {
        access_list: AccessList::default(),
        ..tx
    });
    let HandlerError::Database(error) = evm.transact(&omitted).unwrap_err() else {
        panic!("missing parent slot must propagate")
    };
    assert_eq!(
        error.downcast_ref(),
        Some(&BalError::SlotNotFound {
            address: target,
            slot: U256::ZERO,
        })
    );
    assert_eq!(evm.read_account_info(&sender).unwrap(), original);
}

#[test]
fn a_paid_halt_after_an_unlisted_read_consumes_opening_and_session_witnesses() {
    let owner = Wallet::native(&Secret::new([31; 32]), DEFAULT_CHAIN_ID);
    let sender = owner.address();
    let target = Address::repeat_byte(18);
    let mut db = funded(sender);
    // Read an unlisted slot, then halt on INVALID.
    deploy(&mut db, target, bytes!("5f5450fe"));
    db.insert_account_info(
        &ACCOUNT_MANAGER_ADDRESS,
        AccountInfo::default().with_nonce(1),
    );
    let mut evm = build_evm(DEFAULT_CHAIN_ID, block(5), db, []);
    let call = TxAaNative {
        chain_id: DEFAULT_CHAIN_ID,
        sender,
        auth_mode: AaAuthMode::BootstrapPq as u8,
        nonce_key: 0,
        nonce: 0,
        max_priority_fee_per_gas: 2,
        max_fee_per_gas: 20,
        gas_limit: 500_000,
        to: TxKind::Call(target),
        value: U256::ONE,
        data: Bytes::new(),
        access_list: AccessList::default(),
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: Vec::new(),
    };
    let signed = |tx: TxAaNative| Recovered::new_unchecked(CwTxEnvelope::from(tx), sender);
    let opening = owner.payment(call.clone(), 1, 0, |_| true).unwrap();

    // Both funding and authentication must precede the paid call.
    let mut unfunded = build_evm(DEFAULT_CHAIN_ID, block(5), InMemoryDB::default(), []);
    assert!(unfunded.transact(&signed(opening.clone())).is_err());
    assert!(unfunded.read_account_info(&sender).unwrap().is_none());
    let mut forged = opening.clone();
    forged.value += U256::ONE;
    let original = evm.read_account_info(&sender).unwrap();
    assert!(evm.transact(&signed(forged)).is_err());
    assert_eq!(evm.read_account_info(&sender).unwrap(), original);

    // The authentic opening must publish the key even though the call halts.
    let opening = signed(opening);
    let result = evm.transact(&opening).unwrap().commit();
    assert!(result.is_halt());
    assert_eq!(result.tx_gas_used(), call.gas_limit);
    assert_eq!(result.ext.new_key_blobs.len(), 1);
    let (id, blob) = &result.ext.new_key_blobs[0];
    assert_eq!(*id, owner.key_id());
    assert_eq!(result.state_gas_spent(), (7 * 64 + blob.len() as u64) * 5);
    assert_eq!(
        evm.read_account_info(&target).unwrap().unwrap().balance,
        U256::ZERO
    );
    assert!(evm.transact(&opening).is_err());

    // The successor key authorizes a session in slot two.
    let session = Wallet::registered(&Secret::new([32; 32]), DEFAULT_CHAIN_ID, sender, 0);
    let id = session.key_id();
    let allowance = U256::from(call.gas_limit * 20);
    let selector = [1, 2, 3, 4];
    let data = IAccountManager::addFunctionCallKeyCall {
        keyType: KeyType::WotsC as u8,
        pubkey: session.public_key(),
        target,
        selectors: vec![FixedBytes(selector)],
        allowance,
        validAfter: Default::default(),
        validUntil: Default::default(),
        popSig: session
            .proof(TxAuthRole::FunctionCall, 0, |_| true)
            .unwrap(),
    }
    .abi_encode();
    let slots = [
        aa::slot_account_meta(sender),
        aa::slot_key_blob_registered(id),
        aa::slot_active_key_id(sender, id),
        wots::slot_label(sender, id),
        wots::slot_head(sender, id),
        aa::slot_key_meta(sender, 2),
        aa::slot_key_id(sender, 2),
        aa::slot_key_target(sender, 2),
        aa::slot_key_selectors(sender, 2),
        aa::slot_key_escrow(sender, 2),
    ];
    let register = TxAaNative {
        nonce: 1,
        to: TxKind::Call(ACCOUNT_MANAGER_ADDRESS),
        value: U256::ZERO,
        data: data.into(),
        gas_limit: 1_000_000,
        access_list: AccessList(vec![AccessListItem {
            address: ACCOUNT_MANAGER_ADDRESS,
            storage_keys: slots.into_iter().map(B256::from).collect(),
        }]),
        ..call.clone()
    };
    let register = signed(owner.payment(register, 1, 1, |_| true).unwrap());
    assert!(evm.transact(&register).unwrap().commit().is_success());

    // Only the session counter advances. Charge both balance and allowance
    // at the effective price, leaving the owner's account nonce unchanged.
    let mut scoped = TxAaNative {
        auth_mode: AaAuthMode::Registered as u8,
        nonce_key: 2,
        value: U256::ZERO,
        data: Bytes::copy_from_slice(&selector),
        signers: vec![AaSignerWitness {
            key_slot: 2,
            signature: Bytes::new(),
        }],
        ..call
    };
    scoped.signers[0].signature = session.cosign(&scoped, 1, |_| true).unwrap();
    let debit = U256::from(scoped.gas_limit * 9);
    let scoped = signed(scoped);
    let before = evm.read_account_info(&sender).unwrap().unwrap();
    let result = evm.transact(&scoped).unwrap().commit();
    assert!(result.is_halt());
    assert_eq!(result.tx_gas_used(), 500_000);
    assert_eq!(result.state_gas_spent(), 64 * 5);
    assert!(result.ext.new_key_blobs.is_empty());
    assert!(evm.transact(&scoped).is_err());
    let after = evm.read_account_info(&sender).unwrap().unwrap();
    assert_eq!(after.nonce, before.nonce);
    assert_eq!(after.balance, before.balance - debit);
    let mut word = |key| {
        evm.state_mut()
            .read_committed_storage(&ACCOUNT_MANAGER_ADDRESS, &key)
            .unwrap()
    };
    assert_eq!(word(aa::slot_nonce_2d(sender, 2)), U256::ONE);
    assert_eq!(word(aa::slot_key_escrow(sender, 2)), allowance - debit);
    assert_eq!(wots::cursor(word(wots::slot_head(sender, id))), Some(2));
}

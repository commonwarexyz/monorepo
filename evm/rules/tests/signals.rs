use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, TxKind, U256, keccak256};
use alloy_sol_types::SolCall as _;
use commonware_codec::Encode as _;
use commonware_cryptography::{Secret, Signer, ed25519};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey as FalconKey};
use commonware_cryptography_wots_c::{TreeLayout, WotsCKeccakW512, consensus::EpochTree};
use commonware_evm_rules::{
    AdminValidatorPolicy, CwBlockEnv, CwEvmTypes, CwTxEnvelope, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID,
    IValidatorManager as Manager, StakingPolicy, TxAaNative,
    VALIDATOR_PRECOMPILE_ADDRESS as REGISTRY, ValidatorPeer,
    aa::{
        verification::{Check, RelayRequest, VerifiedByRelay},
        wots::wallet::Wallet,
    },
    build_evm,
    evm::DATA_FLOOR_PER_BYTE,
    staking::{signals, voting},
};
use commonware_utils::{Array, ordered::Map};
use evm2::{
    Evm,
    bytecode::Bytecode,
    env::BlockEnv,
    evm::{AccountInfo, InMemoryDB, SystemTx, TxResult},
    interpreter::opcode::op,
};

const CHAIN: u64 = DEFAULT_CHAIN_ID;
const GAS_LIMIT: u64 = 30_000_000;
const RULES: B256 = B256::repeat_byte(0x51);

fn peer<P: Array>(name: P, port: u16) -> ValidatorPeer<P> {
    ValidatorPeer::symmetric(name, ([127, 0, 0, 1], port).into())
}

fn database<P: Array>(policy: &AdminValidatorPolicy<P>) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        &REGISTRY,
        AccountInfo::new(U256::ZERO, 1, KECCAK256_EMPTY, Some(Bytecode::default())),
    );
    for (address, slot, value) in policy.genesis_storage().unwrap() {
        db.insert_account_storage(&address, &slot, &value);
    }
    db
}

fn block(epoch: u64) -> BlockEnv<CwEvmTypes> {
    BlockEnv::<CwEvmTypes> {
        gas_limit: U256::from(GAS_LIMIT),
        basefee: U256::from(DEFAULT_BASE_FEE),
        ext: CwBlockEnv {
            epoch,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn signed(tx: &TxAaNative) -> Recovered<CwTxEnvelope> {
    let decoded = TxAaNative::decode_2718(&tx.encode_2718()).unwrap();
    let sender = decoded.sender;
    Recovered::new_unchecked(decoded.into(), sender)
}

fn registry_call(
    evm: &mut Evm<'_, CwEvmTypes>,
    caller: Address,
    call: impl alloy_sol_types::SolCall,
) -> TxResult<CwEvmTypes> {
    let tx = SystemTx::new(REGISTRY, call.abi_encode().into()).with_caller(caller);
    evm.system_call(tx).unwrap().commit()
}

fn choice(evm: &mut Evm<'_, CwEvmTypes>, index: u16) -> B256 {
    let result = registry_call(evm, Address::ZERO, Manager::getUpgradeSignalCall { index });
    assert!(result.is_success());
    Manager::getUpgradeSignalCall::abi_decode_returns(&result.output).unwrap()
}

#[test]
fn secondary_registration_keeps_voting_seats_and_network_keys_distinct() {
    let admin = Address::with_last_byte(0xa1);
    let public = |seed| ed25519::PrivateKey::from_seed(seed).public_key();
    let [voter, name, other, rotated] = [1, 2, 3, 4].map(public);
    let validators = Map::try_from([(voter.clone(), peer(voter.clone(), 3001))]).unwrap();
    let policy = AdminValidatorPolicy::new(admin, validators);
    let mut evm = build_evm(CHAIN, block(0), database(&policy), policy.precompiles());
    let add = |name: &ed25519::PublicKey, key: &ed25519::PublicKey| {
        peer(key.clone(), 3002).secondary_registration(name)
    };

    // A secondary must have its own name and handshake key.
    assert!(!registry_call(&mut evm, Address::ZERO, add(&name, &name)).is_success());
    assert!(!registry_call(&mut evm, admin, add(&voter, &name)).is_success());
    assert!(!registry_call(&mut evm, admin, add(&name, &voter)).is_success());
    assert!(registry_call(&mut evm, admin, add(&name, &name)).is_success());
    assert!(!registry_call(&mut evm, admin, add(&other, &name)).is_success());
    let names = registry_call(&mut evm, admin, Manager::getSecondariesCall {});
    assert_eq!(
        Manager::getSecondariesCall::abi_decode_returns(&names.output).unwrap(),
        [Bytes::from(name.encode())]
    );
    let voters = registry_call(&mut evm, admin, Manager::getValidatorsCall {});
    assert_eq!(
        Manager::getValidatorsCall::abi_decode_returns(&voters.output).unwrap(),
        [Bytes::from(voter.encode())]
    );

    // A network registration cannot be used as a shortcut to leadership.
    let id = Bytes::from(name.encode());
    let is_secondary = Manager::isSecondaryCall { name: id.clone() };
    let query = registry_call(&mut evm, admin, is_secondary.clone());
    assert!(Manager::isSecondaryCall::abi_decode_returns(&query.output).unwrap());
    let query = registry_call(
        &mut evm,
        admin,
        Manager::isValidatorCall { name: id.clone() },
    );
    assert!(!Manager::isValidatorCall::abi_decode_returns(&query.output).unwrap());
    let query = registry_call(
        &mut evm,
        admin,
        Manager::isProposerCall { name: id.clone() },
    );
    assert!(!Manager::isProposerCall::abi_decode_returns(&query.output).unwrap());
    let promote = Manager::setProposerCall {
        name: id.clone(),
        proposer: true,
    };
    assert!(!registry_call(&mut evm, admin, promote).is_success());
    let relay = Manager::setSubmissionCall {
        name: id.clone(),
        host: "tx.example".into(),
        port: 443,
    };
    assert!(!registry_call(&mut evm, admin, relay).is_success());
    let query = registry_call(
        &mut evm,
        admin,
        Manager::getSubmissionCall { name: id.clone() },
    );
    let relay = Manager::getSubmissionCall::abi_decode_returns(&query.output).unwrap();
    assert!(relay.host.is_empty() && relay.port == 0);
    assert!(
        !registry_call(
            &mut evm,
            admin,
            peer(other.clone(), 3003).validator_registration(&name)
        )
        .is_success()
    );

    // A key rotation and a bulk validator replacement obey the same uniqueness rule.
    let rotate = |name: &ed25519::PublicKey, key: &ed25519::PublicKey| Manager::setNetworkKeyCall {
        name: name.encode().into(),
        networkKey: key.encode().into(),
    };
    assert!(!registry_call(&mut evm, admin, rotate(&voter, &name)).is_success());
    assert!(!registry_call(&mut evm, admin, rotate(&name, &voter)).is_success());
    assert!(registry_call(&mut evm, admin, rotate(&name, &rotated)).is_success());
    let replace =
        |name: &ed25519::PublicKey, key: &ed25519::PublicKey| Manager::setValidatorsCall {
            names: name.encode().into(),
            networkKeys: key.encode().into(),
            endpoints: vec![peer(key.clone(), 3100).endpoint()],
            proposers: vec![true],
        };
    assert!(!registry_call(&mut evm, admin, replace(&name, &other)).is_success());
    assert!(!registry_call(&mut evm, admin, replace(&other, &rotated)).is_success());
    assert!(registry_call(&mut evm, admin, replace(&other, &other)).is_success());

    // Replacing the committee leaves the secondary reachable until removal.
    let address = Manager::setAddressCall {
        name: id.clone(),
        endpoint: peer(rotated.clone(), 3101).endpoint(),
    };
    assert!(registry_call(&mut evm, admin, address).is_success());
    let query = registry_call(&mut evm, admin, Manager::getPeerCall { name: id.clone() });
    let entry = Manager::getPeerCall::abi_decode_returns(&query.output).unwrap();
    assert_eq!(entry.networkKey.as_ref(), rotated.as_ref());
    assert_eq!(entry.endpoint.port, 3101);
    let remove = Manager::removeSecondaryCall { name: id };
    assert!(!registry_call(&mut evm, Address::ZERO, remove.clone()).is_success());
    assert!(registry_call(&mut evm, admin, remove).is_success());
    let query = registry_call(&mut evm, admin, is_secondary);
    assert!(!Manager::isSecondaryCall::abi_decode_returns(&query.output).unwrap());
}

#[test]
fn secondary_cannot_register_roots_or_endorse_an_upgrade() {
    type Tree = TreeLayout<1, 1>;
    let admin = Address::with_last_byte(0xa1);
    let voter = voting::IdentityKey::from_seed(15).public_key();
    let key = voting::IdentityKey::from_seed(16);
    let name = key.public_key();
    let mut secondary = ValidatorPeer::secondary(name.clone(), ([127, 0, 0, 1], 3002).into());
    let validators = Map::try_from([(voter.clone(), peer(voter.clone(), 3001))]).unwrap();
    let policy = AdminValidatorPolicy::new(admin, validators)
        .with_secondaries(Map::try_from([(name.clone(), secondary.clone())]).unwrap())
        .with_wots::<Tree>();
    let mut evm = build_evm(CHAIN, block(0), database(&policy), policy.precompiles());

    // Both signatures are valid. The only seat belongs to the voter.
    let roots =
        EpochTree::<WotsCKeccakW512, Tree>::build([4; 32], voting::label::<Tree>(CHAIN, &name, 1))
            .roots();
    let record = voting::sign(&key, CHAIN, 1, roots);
    let renewal = signed(&voting::transaction(CHAIN, GAS_LIMIT, 0, &name, &record));
    let endorse = |epoch| {
        signed(&signals::transaction(
            CHAIN,
            GAS_LIMIT,
            0,
            &name,
            epoch,
            RULES,
            &signals::sign(&key, CHAIN, epoch, RULES),
        ))
    };
    for tx in [&renewal, &endorse(0)] {
        assert!(Check::prepare(&mut evm, tx).is_err());
        assert!(evm.transact(tx).is_err());
    }
    assert_eq!(choice(&mut evm, 0), B256::ZERO);
    let count = registry_call(&mut evm, admin, Manager::getActiveValidatorCountCall {});
    assert_eq!(
        Manager::getActiveValidatorCountCall::abi_decode_returns(&count.output).unwrap(),
        U256::ONE
    );

    // Move the same identity into pending seat zero. It can now register
    // the same roots, but only the outgoing voter can endorse in epoch zero.
    let remove = Manager::removeSecondaryCall {
        name: name.encode().into(),
    };
    assert!(registry_call(&mut evm, admin, remove).is_success());
    secondary.proposer = true;
    assert!(registry_call(&mut evm, admin, secondary.validator_registration(&name)).is_success());
    let remove = Manager::removeValidatorCall {
        name: voter.encode().into(),
    };
    assert!(registry_call(&mut evm, admin, remove).is_success());
    assert!(evm.transact(&renewal).unwrap().commit().is_success());
    assert!(evm.transact(&endorse(0)).is_err());
    evm.set_block(block(1));
    assert!(evm.transact(&endorse(1)).unwrap().commit().is_success());
    assert_eq!(choice(&mut evm, 0), RULES);
}

#[test]
fn falcon_endorsement_requires_the_active_signer_and_is_consumed_once() {
    let validator = FalconKey::<FnDsa512>::from_seed(10);
    let outsider = FalconKey::<FnDsa512>::from_seed(11);
    let name = validator.public_key();
    let peers = Map::try_from([(name.clone(), peer(name.clone(), 3001))]).unwrap();
    let ordinary = AdminValidatorPolicy::new(Address::ZERO, peers);
    let policy = ordinary.clone().with_upgrade_signals();
    assert_ne!(
        ordinary.genesis_storage().unwrap(),
        policy.genesis_storage().unwrap()
    );
    let mut env = block(4);
    env.ext.require_access_lists = true;
    env.ext.state_gas_per_byte = 500;
    let mut evm = build_evm(CHAIN, env, database(&policy), policy.precompiles());

    // Only the signed endorsement for this chain, epoch, and choice is valid.
    let request = |chain, epoch, rules, signer: &FalconKey<FnDsa512>| {
        signals::transaction(
            CHAIN,
            GAS_LIMIT,
            0,
            &name,
            epoch,
            rules,
            &signals::sign(signer, chain, epoch, rules),
        )
    };
    let valid = request(CHAIN, 4, RULES, &validator);
    let mut changed_choice = valid.clone();
    let mut call = Manager::signalUpgradeCall::abi_decode(&valid.data).unwrap();
    call.rules = B256::repeat_byte(0x52);
    changed_choice.data = call.abi_encode().into();
    let mut modified_access = valid.clone();
    assert!(
        modified_access.access_list.0[0]
            .storage_keys
            .pop()
            .is_some()
    );
    let mut noncanonical = valid.clone();
    let mut trailing = noncanonical.data.to_vec();
    trailing.extend([0; 32]);
    noncanonical.data = trailing.into();
    let outsider_name = outsider.public_key();
    let outsider_tx = signals::transaction(
        CHAIN,
        GAS_LIMIT,
        0,
        &outsider_name,
        4,
        RULES,
        &signals::sign(&outsider, CHAIN, 4, RULES),
    );
    for invalid in [
        request(CHAIN, 4, RULES, &outsider),
        request(CHAIN + 1, 4, RULES, &validator),
        request(CHAIN, 5, RULES, &validator),
        changed_choice,
        modified_access,
        noncanonical,
        outsider_tx,
    ] {
        let tx = signed(&invalid);
        assert!(Check::prepare(&mut evm, &tx).is_err());
        assert!(evm.transact(&tx).is_err());
    }
    let ordinary_call = Manager::signalUpgradeCall::abi_decode(&valid.data).unwrap();
    assert!(!registry_call(&mut evm, valid.sender, ordinary_call).is_success());
    let mut disabled = build_evm(CHAIN, env, database(&ordinary), ordinary.precompiles());
    assert!(disabled.transact(&signed(&valid)).is_err());

    // Admission discards the record. Execution charges gas and commits both words.
    let tx = signed(&valid);
    assert_eq!(evm.read_account_info(&valid.sender).unwrap(), None);
    assert!(Check::prepare(&mut evm, &tx).unwrap().is_empty());
    let relay_request = RelayRequest {
        raw: valid.encode_2718(),
        keys: vec![],
    };
    assert!(
        VerifiedByRelay::verify_batch(
            CHAIN,
            B256::ZERO,
            &[relay_request],
            &commonware_parallel::Sequential
        )[0]
        .is_err()
    );
    assert_eq!(choice(&mut evm, 0), B256::ZERO);
    let result = evm.transact(&tx).unwrap().commit();
    assert!(result.is_success() && result.ext.priority_fee.is_zero());
    assert_eq!(result.state_gas_spent(), 2 * 64 * 500);
    assert!(result.tx_gas_used() >= DATA_FLOOR_PER_BYTE * valid.data.len() as u64);
    assert_eq!(evm.read_account_info(&valid.sender).unwrap(), None);
    assert_eq!(choice(&mut evm, 0), RULES);
    assert!(evm.validate_tx(&tx).is_err());
    assert!(evm.transact(&tx).is_err());
    let another_choice = signed(&request(CHAIN, 4, B256::repeat_byte(0x53), &validator));
    assert!(evm.validate_tx(&another_choice).is_err());
    assert!(evm.transact(&another_choice).is_err());
}

#[test]
fn slh_endorsements_follow_the_active_roster_across_pending_edits() {
    type Tree = TreeLayout<1, 1>;
    let admin = Address::with_last_byte(0xa1);
    let current = voting::IdentityKey::from_seed(12);
    let pending = voting::IdentityKey::from_seed(13);
    let name = current.public_key();
    let replacement = pending.public_key();
    let genesis = Map::try_from([(name.clone(), peer(name.clone(), 3001))]).unwrap();
    let policy = AdminValidatorPolicy::new(admin, genesis).with_wots::<Tree>();
    let mut evm = build_evm(CHAIN, block(0), database(&policy), policy.precompiles());
    let endorsement = |key: &voting::IdentityKey, epoch| {
        signed(&signals::transaction(
            CHAIN,
            GAS_LIMIT,
            0,
            &key.public_key(),
            epoch,
            RULES,
            &signals::sign(key, CHAIN, epoch, RULES),
        ))
    };

    // Both messages from the same validator have independent sender and storage slots.
    let roots =
        EpochTree::<WotsCKeccakW512, Tree>::build([3; 32], voting::label::<Tree>(CHAIN, &name, 1))
            .roots();
    let record = voting::sign(&current, CHAIN, 1, roots);
    let renewal = voting::transaction(CHAIN, GAS_LIMIT, 0, &name, &record);
    assert_ne!(signals::sender(&name), renewal.sender);
    assert!(
        evm.transact(&signed(&renewal))
            .unwrap()
            .commit()
            .is_success()
    );

    // Replace pending seat zero. Active seat zero still belongs to its original occupant.
    let add = peer(replacement.clone(), 3002).validator_registration(&replacement);
    let remove = Manager::removeValidatorCall {
        name: name.encode().into(),
    };
    assert!(registry_call(&mut evm, admin, add).is_success());
    let count = registry_call(&mut evm, admin, Manager::getActiveValidatorCountCall {});
    assert_eq!(
        Manager::getActiveValidatorCountCall::abi_decode_returns(&count.output).unwrap(),
        U256::ONE
    );
    assert!(registry_call(&mut evm, admin, remove).is_success());
    let index = Manager::getActiveValidatorCall { index: 0 };
    let read = registry_call(&mut evm, admin, index);
    assert_eq!(
        Manager::getActiveValidatorCall::abi_decode_returns(&read.output).unwrap(),
        Bytes::from(name.encode())
    );
    assert!(evm.transact(&endorsement(&pending, 0)).is_err());
    let first = endorsement(&current, 0);
    assert!(evm.transact(&first).unwrap().commit().is_success());
    assert_eq!(choice(&mut evm, 0), RULES);

    // The new occupant can endorse in its own epoch. The reused slot starts empty.
    evm.set_block(block(1));
    assert!(evm.transact(&first).is_err());
    assert!(evm.transact(&endorsement(&current, 1)).is_err());
    assert_eq!(choice(&mut evm, 0), B256::ZERO);
    assert!(
        evm.transact(&endorsement(&pending, 1))
            .unwrap()
            .commit()
            .is_success()
    );
    assert_eq!(choice(&mut evm, 0), RULES);
}

fn quorum_admin() -> Bytes {
    use op::*;

    // The contract requires seat zero's endorsement for the requested rules.
    //
    //   calldata    [ scheduleUpgrade | epoch | rules ]
    //   memory 0    [ getUpgradeSignal | index = 0 ]
    //   memory 128  [ endorsed rules ]
    let mut code = vec![PUSH4];
    code.extend(Manager::getUpgradeSignalCall::SELECTOR);
    code.extend([
        PUSH1,
        224,
        SHL,
        PUSH0,
        MSTORE,
        PUSH1,
        32,
        PUSH1,
        128,
        PUSH1,
        36,
        PUSH0,
        PUSH2,
        2,
        0,
        GAS,
        STATICCALL,
        PUSH1,
        128,
        MLOAD,
        PUSH1,
        36,
        CALLDATALOAD,
        EQ,
        AND,
    ]);
    let allowed = u8::try_from(code.len() + 6).unwrap();
    code.extend([PUSH1, allowed, JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);

    // Forward the caller's calldata to the registry with the contract as caller.
    code.extend([
        CALLDATASIZE,
        PUSH0,
        PUSH0,
        CALLDATACOPY,
        PUSH0,
        PUSH0,
        CALLDATASIZE,
        PUSH0,
        PUSH0,
        PUSH2,
        2,
        0,
        GAS,
        CALL,
        PUSH0,
        MSTORE,
        PUSH1,
        32,
        PUSH0,
        RETURN,
    ]);
    code.into()
}

#[test]
fn admin_contract_can_read_endorsements_and_schedule_its_choice() {
    let owner = Wallet::native(&Secret::new([0x41; 32]), CHAIN);
    let wallet = owner.address();
    let admin = Address::with_last_byte(0x49);
    let signer = ed25519::PrivateKey::from_seed(14);
    let name = signer.public_key();
    let peers = Map::try_from([(name.clone(), peer(name.clone(), 3001))]).unwrap();
    let policy = AdminValidatorPolicy::new(admin, peers).with_upgrade_signals();
    let mut db = database(&policy);
    db.insert_account_info(
        &wallet,
        AccountInfo::default().with_balance(U256::from(10u64.pow(18))),
    );
    let code = quorum_admin();
    db.insert_account_info(
        &admin,
        AccountInfo::new(
            U256::ZERO,
            1,
            keccak256(&code),
            Some(Bytecode::new_legacy(code)),
        ),
    );
    let mut evm = build_evm(CHAIN, block(4), db, policy.precompiles());
    let schedule = Manager::scheduleUpgradeCall {
        epoch: 5,
        rules: RULES,
    };
    let request = |nonce| {
        let tx = TxAaNative {
            chain_id: CHAIN,
            sender: wallet,
            nonce,
            nonce_key: 0,
            auth_mode: 0,
            to: TxKind::Call(admin),
            gas_limit: 500_000,
            max_fee_per_gas: u128::from(DEFAULT_BASE_FEE),
            max_priority_fee_per_gas: 0,
            value: U256::ZERO,
            data: schedule.abi_encode().into(),
            access_list: Default::default(),
            access_mode: 0,
            bootstrap_spec: Bytes::new(),
            signers: Vec::new(),
        };
        signed(&owner.payment(tx, 1, nonce, |_| true).unwrap())
    };

    // The wallet cannot schedule by itself. The contract refuses an empty tally.
    assert!(!registry_call(&mut evm, wallet, schedule.clone()).is_success());
    assert!(evm.transact(&request(0)).unwrap().commit().is_revert());

    // The same request now satisfies the contract's threshold.
    let endorsement = signals::transaction(
        CHAIN,
        GAS_LIMIT,
        0,
        &name,
        4,
        RULES,
        &signals::sign(&signer, CHAIN, 4, RULES),
    );
    assert!(
        evm.transact(&signed(&endorsement))
            .unwrap()
            .commit()
            .is_success()
    );
    let result = evm.transact(&request(1)).unwrap().commit();
    assert!(result.is_success());
    assert_eq!(result.output.as_ref(), U256::ONE.to_be_bytes::<32>());
    let result = registry_call(&mut evm, wallet, Manager::getUpgradeCall {});
    let scheduled = Manager::getUpgradeCall::abi_decode_returns(&result.output).unwrap();
    assert_eq!((scheduled.epoch, scheduled.rules), (5, RULES));
}

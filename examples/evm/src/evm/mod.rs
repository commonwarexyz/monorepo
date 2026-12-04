//! `evm2` execution engine configuration, single custom transaction handler,
//! and custom Validator Set precompile.
//!
//! # Design Notes
//!
//! - Only our single custom transaction type (`TX_TYPE_BYTE = 0x7e`) is
//!   registered in the [`TxRegistry`].
//! - Transaction fees (`gas_used * effective_gas_price`) are burned rather than
//!   credited to `block.beneficiary` inside per-transaction execution. This
//!   eliminates artificial WAW contention on the coinbase account across
//!   parallel transactions while preserving exact equivalence between parallel
//!   and sequential execution.
//! - [`CommonwareBlockEnvExt`] carries the current consensus `epoch` so the
//!   Validator Set precompile can maintain deterministic epoch-boundary
//!   snapshots.

pub mod clob;
pub mod precompile;

pub use precompile::{
    CustomPrecompiles, IValidatorManager, SLOT_ADMIN, SLOT_LAST_MODIFIED_EPOCH_TAG,
    SLOT_PREV_VALIDATOR_COUNT, SLOT_VALIDATOR_COUNT, VALIDATOR_PRECOMPILE_ADDRESS,
    all_precompile_slots, genesis_storage_entries, read_validator_set_for_epoch,
};

use crate::types::{TX_TYPE_BYTE, UnsignedTx};
use alloy_consensus::transaction::Recovered;
use alloy_eips::eip2718::Typed2718;
use alloy_primitives::{Address, TxKind, U256};
use commonware_cryptography::PublicKey;
use evm2::{
    BaseEvmConfig, Evm, EvmConfigSelector, EvmFeatures, ExecutionConfig, SpecId, TxResult,
    TxResultWithState, Version,
    env::{BlockEnvExt, TxEnvExt},
    ethereum::{
        charge_upfront, execute_initial_frame, finalize_gas, initial_gas_and_reservoir,
        intrinsic_and_floor_gas, prepare_initial_frame, validate_block_gas_limit,
        validate_chain_id, validate_create_initcode, validate_execution_gas_limit_cap,
        validate_floor_gas, validate_gas_price, validate_intrinsic_gas,
        validate_nonce_not_overflow, validate_sender_and_bump_nonce, validate_tx_gas_limit_cap,
        warm_base_accounts,
    },
    evm::{DynDatabase, config::EvmTypesHost, handler::GasSettlement},
    interpreter::GasTracker,
    registry::{HandlerResult, TxRegistry, TxRequest, handler},
};
use evm2_jit::{
    evm2_evm::JitInterpreterRunner,
    runtime::{HostConfig, JitBackend, RuntimeConfig, RuntimeStatsSnapshot},
};
use std::sync::{Arc, OnceLock};

/// Active base EVM specification used by this example.
pub const ACTIVE_SPEC: SpecId = SpecId::OSAKA;

/// Custom transaction wrapper passed to `evm2::Evm::transact`.
///
/// Stores flat reusable access-list buffers so worker loops can call
/// [`Self::reset_from`] in place with zero heap allocations per transaction.
#[derive(Clone, Debug, Default)]
pub struct EvmTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub to: Option<Address>,
    pub value: U256,
    pub data: alloy_primitives::Bytes,
    pub access_list_accounts: u64,
    pub access_list_storage_keys: u64,
    /// Flat reusable `(address, slot_range)` descriptors for EIP-2930 pre-warming.
    pub prewarm_entries: Vec<(Address, std::ops::Range<usize>)>,
    /// Flat reusable storage slot buffer backing `prewarm_entries`.
    pub prewarm_slots: Vec<U256>,
}

impl EvmTx {
    /// Builds an [`EvmTx`] from an [`UnsignedTx`] without cloning access-list vectors.
    pub fn from_unsigned(tx: &UnsignedTx) -> Self {
        let mut out = Self::default();
        out.reset_from(tx);
        out
    }

    /// Re-populates this [`EvmTx`] in place from `tx`, reusing its flat prewarm buffers.
    #[inline]
    pub fn reset_from(&mut self, tx: &UnsignedTx) {
        self.chain_id = tx.chain_id;
        self.nonce = tx.nonce;
        self.gas_limit = tx.gas_limit;
        self.max_fee_per_gas = tx.max_fee_per_gas;
        self.to = tx.to;
        self.value = tx.value;
        self.data = tx.data.clone();
        self.access_list_accounts = tx.access_list.len() as u64;
        self.prewarm_entries.clear();
        self.prewarm_slots.clear();
        let mut total_slots = 0u64;
        for entry in &tx.access_list {
            let start = self.prewarm_slots.len();
            self.prewarm_slots
                .extend(entry.storage_keys.iter().map(|&(slot, _)| slot));
            let end = self.prewarm_slots.len();
            total_slots += (end - start) as u64;
            self.prewarm_entries.push((entry.address, start..end));
        }
        self.access_list_storage_keys = total_slots;
    }
}

impl Typed2718 for EvmTx {
    fn ty(&self) -> u8 {
        TX_TYPE_BYTE
    }
}

/// Recovered transaction envelope accepted by `Evm::transact`.
pub type RecoveredEvmTx = Recovered<EvmTx>;

/// Block environment extension carrying the active consensus epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommonwareBlockEnvExt {
    /// Active consensus epoch number (used by the validator precompile).
    pub epoch: u64,
}

/// Transaction result extension recording the burned transaction fee.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommonwareTxResultExt {
    /// Effective gas price paid (in wei).
    pub effective_gas_price: u128,
    /// Total fee burned (`gas_used * effective_gas_price`).
    pub fee_burned: U256,
}

/// Custom `evm2` type family for the Commonware EVM example.
#[derive(Clone, Copy, Debug)]
pub struct CommonwareEvmTypes;

/// Config selector delegating to unmodified Osaka dispatch tables.
#[derive(Clone, Copy, Debug)]
pub struct CommonwareConfigSelector;

impl EvmConfigSelector<CommonwareEvmTypes> for CommonwareConfigSelector {
    type Config<const BASE_SPEC_ID: u32, const CUSTOM_SPEC_ID: u32> = BaseEvmConfig<BASE_SPEC_ID>;

    fn execution_config(spec_id: SpecId) -> ExecutionConfig<CommonwareEvmTypes> {
        let _ = spec_id;
        ExecutionConfig::for_config::<BaseEvmConfig<{ SpecId::OSAKA as u32 }>>()
    }
}

impl EvmTypesHost for CommonwareEvmTypes {
    type ConfigSelector = CommonwareConfigSelector;
    type SpecId = SpecId;
    type Tx = EvmTx;
    type EvmExt = ();
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = CommonwareTxResultExt;
    type BlockEnvExt = CommonwareBlockEnvExt;
    type Host<'a> = Evm<'a, Self>;
}

/// Prepared state carried between custom transaction preparation and execution.
#[derive(Clone, Copy, Debug)]
struct PreparedCustomTx {
    caller: Address,
    gas_price: U256,
    effective_gas_price: u128,
    intrinsic: u64,
    initial_state_gas: u64,
    floor_gas: u64,
    sender_nonce: u64,
}

fn prepare_custom_tx(
    req: &mut TxRequest<'_, '_, CommonwareEvmTypes, EvmTx>,
) -> HandlerResult<PreparedCustomTx> {
    let caller = req.tx.signer();
    let tx = req.tx.inner();
    let gas_price = U256::from(tx.max_fee_per_gas);
    let to = tx.to.map_or(TxKind::Create, TxKind::Call);

    validate_gas_price(req.host.version(), gas_price, req.host.block().basefee)?;
    validate_chain_id(req.host.version(), Some(tx.chain_id), false)?;
    validate_tx_gas_limit_cap(req.host.version(), tx.gas_limit)?;
    validate_block_gas_limit(req.host.version(), tx.gas_limit, req.host.block().gas_limit)?;
    validate_create_initcode(req.host.version(), to, &tx.data)?;
    validate_nonce_not_overflow(tx.nonce)?;

    let (intrinsic, floor_gas) = intrinsic_and_floor_gas(
        req.host.version(),
        caller,
        to,
        &tx.data,
        tx.access_list_accounts,
        tx.access_list_storage_keys,
        tx.value,
    );
    let initial_state_gas = 0;
    validate_intrinsic_gas(tx.gas_limit, intrinsic, initial_state_gas)?;
    validate_floor_gas(tx.gas_limit, floor_gas)?;
    validate_execution_gas_limit_cap(req.host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    let max_gas_cost = U256::from(tx.gas_limit) * gas_price;
    let sender_nonce = validate_sender_and_bump_nonce(
        req.host,
        caller,
        tx.nonce,
        max_gas_cost.saturating_add(tx.value),
    )?;

    warm_base_accounts(req.host, to);
    for (addr, slot_range) in &tx.prewarm_entries {
        req.host
            .state_mut()
            .prewarm_storage(addr, tx.prewarm_slots[slot_range.clone()].iter().copied());
    }
    charge_upfront(req.host, caller, max_gas_cost)?;

    Ok(PreparedCustomTx {
        caller,
        gas_price,
        effective_gas_price: tx.max_fee_per_gas,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
    })
}

fn execute_custom_tx(
    req: TxRequest<'_, '_, CommonwareEvmTypes, EvmTx>,
    prepared: PreparedCustomTx,
) -> HandlerResult<TxResult<CommonwareEvmTypes>> {
    let tx = req.tx.inner();
    let to = tx.to.map_or(TxKind::Create, TxKind::Call);

    let (execution_gas_limit, reservoir) = initial_gas_and_reservoir(
        req.host.version(),
        tx.gas_limit,
        prepared.intrinsic,
        prepared.initial_state_gas,
    );
    *req.host.tx_env_mut() = TxEnvExt {
        origin: prepared.caller,
        gas_price: prepared.gas_price,
        chain_id: U256::from(req.host.version().chain_id),
        ..TxEnvExt::default()
    };

    let mut tx_gas =
        GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let frame = prepare_initial_frame(
        req.host,
        prepared.caller,
        prepared.sender_nonce,
        to,
        &tx.data,
        tx.value,
        &mut tx_gas,
    )?;
    let msg_result =
        execute_initial_frame(req.host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;

    let mut result = finalize_gas(
        req.host,
        GasSettlement {
            caller: prepared.caller,
            gas_price: prepared.gas_price,
            gas_limit: tx.gas_limit,
            floor_gas: prepared.floor_gas,
            initial_state_gas: prepared.initial_state_gas,
            result: msg_result,
        },
    )?;

    let gas_used = result.tx_gas_used();
    let fee_burned = if req.host.feature(EvmFeatures::FEE_CHARGE) {
        let gas_remaining = tx.gas_limit.saturating_sub(gas_used);
        let refund = U256::from(gas_remaining) * prepared.gas_price;
        req.host
            .state_mut()
            .account(&prepared.caller)?
            .add_balance(refund);
        U256::from(gas_used) * prepared.gas_price
    } else {
        U256::ZERO
    };
    result.ext = CommonwareTxResultExt {
        effective_gas_price: prepared.effective_gas_price,
        fee_burned,
    };
    Ok(result)
}

/// Builds the single-transaction-type [`TxRegistry`] for this chain.
pub fn custom_tx_registry() -> TxRegistry<CommonwareEvmTypes, TxResult<CommonwareEvmTypes>> {
    TxRegistry::new().with_handler(
        TX_TYPE_BYTE,
        |tx: &EvmTx| Some(tx),
        handler(prepare_custom_tx, execute_custom_tx),
    )
}

/// Parameters describing the block context passed to `evm2`.
#[derive(Clone, Copy, Debug)]
pub struct BlockContext {
    /// Chain ID.
    pub chain_id: u64,
    /// Active consensus epoch.
    pub epoch: u64,
    /// Block number (height).
    pub number: u64,
    /// Block timestamp in seconds.
    pub timestamp: u64,
    /// Block gas limit.
    pub gas_limit: u64,
    /// Block base fee (in wei).
    pub base_fee: u128,
    /// Block proposer EVM address.
    pub beneficiary: Address,
    /// Maximum validators allowed by the epoch/term DKG inclusion window.
    pub max_participants: usize,
}

impl BlockContext {
    /// Converts into an `evm2` [`BlockEnvExt`].
    pub fn to_block_env(&self) -> BlockEnvExt<CommonwareBlockEnvExt> {
        BlockEnvExt {
            number: U256::from(self.number),
            beneficiary: self.beneficiary,
            timestamp: U256::from(self.timestamp),
            gas_limit: U256::from(self.gas_limit),
            basefee: U256::from(self.base_fee),
            ext: CommonwareBlockEnvExt { epoch: self.epoch },
            ..BlockEnvExt::default()
        }
    }
}

/// Returns the process-wide shared `evm2` LLVM JIT runner configured for
/// [`CommonwareEvmTypes`].
pub fn shared_jit_runner() -> Arc<JitInterpreterRunner> {
    static RUNNER: OnceLock<Arc<JitInterpreterRunner>> = OnceLock::new();
    Arc::clone(RUNNER.get_or_init(|| {
        let config = RuntimeConfig {
            enabled: true,
            host: HostConfig::for_types::<CommonwareEvmTypes>(),
            ..RuntimeConfig::default()
        }
        .with_env_overrides()
        .expect("valid EVM2_JIT_* environment configuration");
        let backend = JitBackend::new(config).expect("initialize evm2 JIT backend");
        Arc::new(JitInterpreterRunner::new(backend))
    }))
}

/// Returns a point-in-time snapshot of process-wide `evm2` JIT runtime statistics.
pub fn jit_stats() -> RuntimeStatsSnapshot {
    shared_jit_runner().backend().stats()
}

/// Constructs an `evm2` instance configured for this chain with the shared
/// LLVM JIT interpreter runner enabled.
pub fn build_evm<'a, P: PublicKey + 'static>(
    block_ctx: &BlockContext,
    database: impl DynDatabase + 'a,
    disable_fee_and_nonce_checks: bool,
) -> Evm<'a, CommonwareEvmTypes> {
    let mut version = Version::new(ACTIVE_SPEC);
    version.chain_id = block_ctx.chain_id;
    if disable_fee_and_nonce_checks {
        version.features.remove(EvmFeatures::NONCE_CHECK);
        version.features.remove(EvmFeatures::BALANCE_CHECK);
        version.features.remove(EvmFeatures::FEE_CHARGE);
        version.features.remove(EvmFeatures::BASE_FEE_CHECK);
    }
    let config = ExecutionConfig::for_spec_and_version(ACTIVE_SPEC, version);
    let mut evm = Evm::new_with_execution_config_and_ext(
        config,
        ACTIVE_SPEC,
        block_ctx.to_block_env(),
        custom_tx_registry(),
        database,
        CustomPrecompiles::<P>::with_max_participants(ACTIVE_SPEC, block_ctx.max_participants),
        (),
    );
    evm.set_shared_interpreter_runner(shared_jit_runner());
    evm
}

/// Executes a single recovered transaction and detaches its owned [`PendingState`](evm2::PendingState).
pub fn execute_detached<P: PublicKey + 'static>(
    block_ctx: &BlockContext,
    database: impl DynDatabase,
    sender: Address,
    tx: &UnsignedTx,
) -> HandlerResult<TxResultWithState<CommonwareEvmTypes>> {
    let mut evm = build_evm::<P>(block_ctx, database, false);
    let recovered = Recovered::new_unchecked(EvmTx::from_unsigned(tx), sender);
    let executed = evm.transact(&recovered)?;
    Ok(executed.detach())
}

/// Computes the exact intrinsic gas and EIP-7623 floor gas for `tx`.
pub fn compute_intrinsic_and_floor_gas(sender: Address, tx: &UnsignedTx) -> (u64, u64) {
    let version = Version::new(ACTIVE_SPEC);
    let to = tx.to.map_or(TxKind::Create, TxKind::Call);
    intrinsic_and_floor_gas(
        &version,
        sender,
        to,
        &tx.data,
        tx.access_list.len() as u64,
        tx.total_storage_keys() as u64,
        tx.value,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AccessListEntry;
    use alloy_primitives::{B256, Bytes};
    use alloy_sol_types::SolCall;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_utils::ordered::Set;
    use evm2::evm::{AccountInfo, InMemoryDB};

    fn setup_precompile_db(
        admin: Address,
        other: Address,
        validators: &Set<ed25519::PublicKey>,
    ) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &admin,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000_u128)),
        );
        db.insert_account_info(
            &other,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000_u128)),
        );
        db.insert_account_info(
            &VALIDATOR_PRECOMPILE_ADDRESS,
            AccountInfo::default().with_nonce(1),
        );
        for (slot, val) in genesis_storage_entries(admin, validators) {
            db.insert_account_storage(&VALIDATOR_PRECOMPILE_ADDRESS, &slot, &val);
        }
        db
    }

    #[test]
    fn precompile_enforces_admin_and_rotates_validators_with_epoch_snapshot() {
        let signers: Vec<_> = (0..5).map(ed25519::PrivateKey::from_seed).collect();
        let initial = Set::from_iter_dedup(signers[0..4].iter().map(|s| s.public_key()));
        let admin = Address::repeat_byte(0xaa);
        let non_admin = Address::repeat_byte(0xbb);
        let new_admin = Address::repeat_byte(0xcc);
        let db = setup_precompile_db(admin, non_admin, &initial);

        let ctx = BlockContext {
            chain_id: 13370,
            epoch: 1,
            number: 10,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let mut evm = build_evm::<ed25519::PublicKey>(&ctx, db, false);

        // Non-admin cannot add a validator.
        let pk4 = B256::from_slice(signers[4].public_key().as_ref());
        let add_calldata =
            Bytes::from(IValidatorManager::addValidatorCall { pubkey: pk4 }.abi_encode());
        let bad_tx = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 500_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(VALIDATOR_PRECOMPILE_ADDRESS),
                value: U256::ZERO,
                data: add_calldata.clone(),
                access_list: vec![AccessListEntry::write(VALIDATOR_PRECOMPILE_ADDRESS, vec![])],
            }),
            non_admin,
        );
        let res = evm.transact(&bad_tx).expect("tx executes").commit();
        assert!(!res.is_success(), "non-admin mutation must revert");

        // Admin adds validator 4.
        let good_tx = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 500_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(VALIDATOR_PRECOMPILE_ADDRESS),
                value: U256::ZERO,
                data: add_calldata,
                access_list: vec![AccessListEntry::write(VALIDATOR_PRECOMPILE_ADDRESS, vec![])],
            }),
            admin,
        );
        let res = evm.transact(&good_tx).expect("tx executes").commit();
        assert!(res.is_success());

        // Admin transfers admin role to new_admin.
        let transfer_admin_tx = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 1,
                gas_limit: 500_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(VALIDATOR_PRECOMPILE_ADDRESS),
                value: U256::ZERO,
                data: Bytes::from(
                    IValidatorManager::setAdminCall {
                        newAdmin: new_admin,
                    }
                    .abi_encode(),
                ),
                access_list: vec![AccessListEntry::write(VALIDATOR_PRECOMPILE_ADDRESS, vec![])],
            }),
            admin,
        );
        let res = evm
            .transact(&transfer_admin_tx)
            .expect("tx executes")
            .commit();
        assert!(res.is_success());

        // Query getValidators and getAdmin.
        let query_tx = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 2,
                gas_limit: 500_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(VALIDATOR_PRECOMPILE_ADDRESS),
                value: U256::ZERO,
                data: Bytes::from(IValidatorManager::getValidatorsCall {}.abi_encode()),
                access_list: vec![AccessListEntry::read(VALIDATOR_PRECOMPILE_ADDRESS, vec![])],
            }),
            admin,
        );
        let res = evm.transact(&query_tx).expect("tx executes").discard();
        assert!(res.is_success());
        let decoded = IValidatorManager::getValidatorsCall::abi_decode_returns(&res.output)
            .expect("decode validators");
        assert_eq!(decoded.len(), 5);
        assert!(decoded.contains(&pk4));
    }

    #[test]
    fn precompile_rejects_delegatecall_admin_bypass() {
        use alloy_primitives::keccak256;
        use evm2::interpreter::op;

        let signers: Vec<_> = (10..14).map(ed25519::PrivateKey::from_seed).collect();
        let initial = Set::from_iter_dedup(signers.iter().map(|s| s.public_key()));
        let admin = Address::repeat_byte(0xaa);
        let attacker = Address::repeat_byte(0xdd);
        let proxy = Address::repeat_byte(0xef);
        let mut db = setup_precompile_db(admin, attacker, &initial);

        // Proxy contract forwards its calldata via DELEGATECALL to VALIDATOR_PRECOMPILE_ADDRESS.
        // CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY PUSH0 PUSH0 CALLDATASIZE PUSH0 PUSH2 0x0200 GAS DELEGATECALL
        // PUSH0 MSTORE PUSH1 32 PUSH0 RETURN (actually revert if delegatecall returns 0)
        let precompile_u16 = u16::from_be_bytes([
            VALIDATOR_PRECOMPILE_ADDRESS.as_slice()[18],
            VALIDATOR_PRECOMPILE_ADDRESS.as_slice()[19],
        ]);
        let mut code = vec![
            op::CALLDATASIZE,
            op::PUSH0,
            op::PUSH0,
            op::CALLDATACOPY,
            op::PUSH0,
            op::PUSH0,
            op::CALLDATASIZE,
            op::PUSH0,
            op::PUSH2,
            (precompile_u16 >> 8) as u8,
            (precompile_u16 & 0xff) as u8,
            op::GAS,
            op::DELEGATECALL,
            op::ISZERO,
            op::PUSH1,
            20,
            op::JUMPI,
            op::STOP,
            op::JUMPDEST,
            op::PUSH0,
            op::PUSH0,
            op::REVERT,
        ];
        // Fix JUMPDEST offset dynamically.
        let jumpdest_pos = code.iter().position(|&b| b == op::JUMPDEST).unwrap() as u8;
        code[15] = jumpdest_pos;
        let code_bytes = Bytes::from(code);
        let _code_hash = keccak256(&code_bytes);
        let bytecode = evm2::bytecode::Bytecode::new_legacy(code_bytes);
        db.insert_account_info(
            &proxy,
            AccountInfo::default().with_nonce(1).with_code(bytecode),
        );

        let ctx = BlockContext {
            chain_id: 13370,
            epoch: 1,
            number: 10,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let mut evm = build_evm::<ed25519::PublicKey>(&ctx, db, false);

        // Admin calls malicious proxy which DELEGATECALLs setAdmin(attacker) on precompile.
        let calldata =
            Bytes::from(IValidatorManager::setAdminCall { newAdmin: attacker }.abi_encode());
        let tx = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 500_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(proxy),
                value: U256::ZERO,
                data: calldata,
                access_list: vec![
                    AccessListEntry::read(proxy, vec![]),
                    AccessListEntry::write(VALIDATOR_PRECOMPILE_ADDRESS, vec![]),
                ],
            }),
            admin,
        );
        let res = evm.transact(&tx).expect("tx executes").commit();
        assert!(
            !res.is_success(),
            "DELEGATECALL mutation to precompile must revert"
        );
    }

    #[test]
    fn jit_compiles_and_executes_commonware_evm_types() {
        use evm2::{
            InterpreterRunner as _,
            interpreter::{Host as _, op},
        };

        let sender = Address::repeat_byte(0x11);
        let contract = Address::repeat_byte(0x22);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000_u128)),
        );
        // Simple contract: PUSH1 0x2a PUSH0 MSTORE PUSH1 0x20 PUSH0 RETURN (returns 42)
        let bytecode = evm2::bytecode::Bytecode::new_legacy(Bytes::from_static(&[
            op::PUSH1,
            0x2a,
            op::PUSH0,
            op::MSTORE,
            op::PUSH1,
            0x20,
            op::PUSH0,
            op::RETURN,
        ]));
        db.insert_account_info(
            &contract,
            AccountInfo::default().with_nonce(1).with_code(bytecode),
        );

        let backend = JitBackend::new(RuntimeConfig {
            enabled: true,
            blocking: true,
            host: HostConfig::for_types::<CommonwareEvmTypes>(),
            ..RuntimeConfig::default()
        })
        .expect("create blocking JIT backend");
        let runner = Arc::new(JitInterpreterRunner::new(backend));

        let ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let mut evm = build_evm::<ed25519::PublicKey>(&ctx, db, false);
        assert!(
            runner.supports(evm.execution_config()),
            "JIT runner must support CommonwareEvmTypes"
        );
        let dyn_runner: Arc<dyn evm2::InterpreterRunner<CommonwareEvmTypes>> =
            Arc::clone(&runner) as Arc<dyn evm2::InterpreterRunner<CommonwareEvmTypes>>;
        evm.set_shared_interpreter_runner(dyn_runner);

        let tx = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 100_000,
                max_fee_per_gas: 1_000_000_000,
                to: Some(contract),
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: vec![AccessListEntry::read(contract, vec![])],
            }),
            sender,
        );
        let res = evm.transact(&tx).expect("JIT tx executes").commit();
        assert!(res.is_success());
        assert_eq!(U256::from_be_slice(&res.output), U256::from(0x2a_u64));

        let stats = runner.backend().stats();
        assert!(
            stats.compilations_succeeded >= 1,
            "expected JIT compilation, got {stats:?}"
        );
        assert!(
            stats.lookup_hits >= 1,
            "expected JIT lookup hit, got {stats:?}"
        );
        assert_eq!(
            stats.interpreter_fallbacks, 0,
            "expected zero interpreter fallbacks, got {stats:?}"
        );
    }

    #[test]
    fn clob_contract_matches_orders_under_jit() {
        use super::clob::{
            clob_ask_slot, clob_bid_slot, clob_contract_initcode, clob_seq_slot, clob_trader_slot,
            encode_clob_calldata,
        };
        use crate::types::AccessMode;

        let sender = Address::repeat_byte(0x11);
        let contract = sender.create(0);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo::default().with_balance(U256::from(10_000_000_000_000_000_000_u128)),
        );
        let backend = JitBackend::new(RuntimeConfig {
            enabled: true,
            blocking: true,
            host: HostConfig::for_types::<CommonwareEvmTypes>(),
            ..RuntimeConfig::default()
        })
        .expect("create blocking JIT backend");
        let runner = Arc::new(JitInterpreterRunner::new(backend));

        let ctx = BlockContext {
            chain_id: 13370,
            epoch: 0,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 1_000_000_000,
            beneficiary: Address::repeat_byte(0x01),
            max_participants: crate::types::MAX_PARTICIPANTS.get() as usize,
        };
        let mut evm = build_evm::<ed25519::PublicKey>(&ctx, db, false);
        let dyn_runner: Arc<dyn evm2::InterpreterRunner<CommonwareEvmTypes>> =
            Arc::clone(&runner) as Arc<dyn evm2::InterpreterRunner<CommonwareEvmTypes>>;
        evm.set_shared_interpreter_runner(dyn_runner);

        // 1. Deploy CLOB contract
        let deploy = Recovered::new_unchecked(
            EvmTx::from_unsigned(&UnsignedTx {
                chain_id: 13370,
                nonce: 0,
                gas_limit: 500_000,
                max_fee_per_gas: 1_000_000_000,
                to: None,
                value: U256::ZERO,
                data: clob_contract_initcode(),
                access_list: vec![AccessListEntry::write(contract, Vec::new())],
            }),
            sender,
        );
        let deploy_res = evm.transact(&deploy).expect("deploy CLOB").commit();
        assert!(deploy_res.is_success(), "deploy failed: {deploy_res:?}");
        assert_eq!(deploy_res.created_address, Some(contract));

        let send_order = |evm: &mut Evm<'_, CommonwareEvmTypes>,
                          nonce: u64,
                          market: u64,
                          trader: u64,
                          is_buy: bool,
                          price: u64,
                          qty: u64| {
            let tx = Recovered::new_unchecked(
                EvmTx::from_unsigned(&UnsignedTx {
                    chain_id: 13370,
                    nonce,
                    gas_limit: 200_000,
                    max_fee_per_gas: 1_000_000_000,
                    to: Some(contract),
                    value: U256::ZERO,
                    data: encode_clob_calldata(market, trader, is_buy, price, qty),
                    access_list: vec![AccessListEntry::read(
                        contract,
                        vec![
                            (clob_bid_slot(market), AccessMode::Write),
                            (clob_ask_slot(market), AccessMode::Write),
                            (clob_seq_slot(market), AccessMode::Write),
                            (clob_trader_slot(market, trader), AccessMode::Write),
                        ],
                    )],
                }),
                sender,
            );
            let res = evm.transact(&tx).expect("CLOB order executes").commit();
            assert!(res.is_success(), "CLOB tx reverted: {res:?}");
            assert_eq!(res.logs.len(), 1, "expected LOG3 Trade/Order event");
            assert_eq!(res.output.len(), 64);
            let fill = U256::from_be_slice(&res.output[32..64]).to::<u64>();
            (fill, res.tx_gas_used())
        };

        // 2. Resting bid: buy 100 @ 5000 -> fill 0
        let (fill1, gas1) = send_order(&mut evm, 1, 7, 1, true, 5000, 100);
        assert_eq!(fill1, 0);

        // 3. Crossing sell: sell 60 @ 4950 -> fills 60 against bid @ 5000!
        let (fill2, gas2) = send_order(&mut evm, 2, 7, 2, false, 4950, 60);
        assert_eq!(fill2, 60);

        // 4. Crossing sell: sell 100 @ 4900 -> fills remaining 40 @ 5000, rests 60 on ask @ 4900!
        let (fill3, gas3) = send_order(&mut evm, 3, 7, 3, false, 4900, 100);
        assert_eq!(fill3, 40);

        // 5. Crossing buy: buy 50 @ 4950 -> fills 50 against ask @ 4900!
        let (fill4, gas4) = send_order(&mut evm, 4, 7, 4, true, 4950, 50);
        assert_eq!(fill4, 50);
        assert!(gas1 > 21_000 && gas2 > 21_000 && gas3 > 21_000 && gas4 > 21_000);
        let stats = runner.backend().stats();
        assert!(
            stats.compilations_succeeded >= 1,
            "expected CLOB JIT compilation, got {stats:?}"
        );
        assert_eq!(
            stats.interpreter_fallbacks, 0,
            "expected zero interpreter fallbacks on CLOB, got {stats:?}"
        );
        eprintln!(
            "CLOB JIT gas: rest={gas1} partial_cross={gas2} full_cross_and_rest={gas3} buy_cross={gas4} jit_hits={}",
            stats.lookup_hits
        );
    }
}

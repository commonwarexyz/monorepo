//! The account manager and its transaction type are installed together.

use super::{
    AaAuthMode, TxAaNative, aa_precompiles, slot_key_escrow, slot_nonce_2d,
    tx::{AaEnvelope, execute_aa_native, prepare_aa_native},
};
use crate::{
    ACCOUNT_MANAGER_ADDRESS, CustomTransaction, CwEvmTypes, CwTxEnvelope, Extension,
    ExtensionRegistry, NonceSlot, eip1559_effective_gas_price, tx::TX_AA_NATIVE_TYPE,
};
use alloy_consensus::Transaction;
use alloy_eips::{eip2718::Typed2718, eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use evm2::{
    evm::TxResult,
    precompiles::Precompiles,
    registry::{self, HandlerResult, TxHandler, TxRequest},
};
use std::{num::NonZeroU16, sync::Arc};

/// Native account abstraction, including the wallet and signature precompiles.
/// A host can delegate type `0x7a` decoding and configuration to these callbacks
/// while installing its own formats under a new revision ID.
pub const NATIVE_AA: Extension = Extension {
    id: B256::new(*b"_COMMONWARE_EVM_AA_EXTENSIONS_V2"),
    decode,
    configure,
};

fn decode(raw: &mut &[u8], chain: u64) -> Result<(Arc<dyn CustomTransaction>, Address), String> {
    let tx = TxAaNative::decode_2718(raw)?;
    tx.validate_stateless(chain)?;
    *raw = &[];
    let sender = tx.sender;
    Ok((Arc::new(AaEnvelope::from(tx)), sender))
}

fn configure(registry: &mut ExtensionRegistry<'_>, precompiles: &mut Precompiles<CwEvmTypes>) {
    registry.register(
        TX_AA_NATIVE_TYPE,
        CwTxEnvelope::as_custom::<AaEnvelope>,
        Native(registry::handler(prepare_aa_native, execute_aa_native)),
    );
    for precompile in aa_precompiles() {
        precompiles.as_map_mut().insert(precompile);
    }
}

impl CustomTransaction for AaEnvelope {
    fn nonce_slot(&self) -> Option<NonceSlot> {
        Some(NonceSlot {
            index: NonZeroU16::new(self.nonce_key)?,
            address: ACCOUNT_MANAGER_ADDRESS,
            nonce: slot_nonce_2d(self.sender, self.nonce_key),
            allowance: Some(slot_key_escrow(self.sender, self.nonce_key)),
        })
    }
}

impl Typed2718 for AaEnvelope {
    fn ty(&self) -> u8 {
        TX_AA_NATIVE_TYPE
    }
}

impl Transaction for AaEnvelope {
    fn chain_id(&self) -> Option<u64> {
        Some(self.chain_id)
    }

    fn nonce(&self) -> u64 {
        self.nonce
    }

    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    fn gas_price(&self) -> Option<u128> {
        None
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.max_fee_per_gas
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        Some(self.max_priority_fee_per_gas)
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        None
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.max_priority_fee_per_gas
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        base_fee.map_or(self.max_fee_per_gas, |base| {
            eip1559_effective_gas_price(self.max_fee_per_gas, self.max_priority_fee_per_gas, base)
        })
    }

    fn is_dynamic_fee(&self) -> bool {
        true
    }

    fn kind(&self) -> TxKind {
        self.to
    }

    fn is_create(&self) -> bool {
        self.to.is_create()
    }

    fn value(&self) -> U256 {
        self.value
    }

    fn input(&self) -> &Bytes {
        &self.data
    }

    fn access_list(&self) -> Option<&AccessList> {
        Some(&self.access_list)
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        None
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        None
    }
}

// Wallet authorization ends before the user call. A fee-free epoch submission
// calls the registry to authorize the validator's vote keys or upgrade signal.
// Evm::validate_tx discards the registry writes, including the new epoch tag.
struct Native<H>(H);

impl<H: TxHandler<CwEvmTypes, AaEnvelope, TxResult<CwEvmTypes>>>
    TxHandler<CwEvmTypes, AaEnvelope, TxResult<CwEvmTypes>> for Native<H>
{
    fn validate(&self, req: TxRequest<'_, '_, CwEvmTypes, AaEnvelope>) -> HandlerResult<()> {
        if req.tx.inner().auth_mode == AaAuthMode::VoteKeys as u8 {
            self.0.execute(req).map(drop)
        } else {
            self.0.validate(req)
        }
    }

    fn execute(
        &self,
        req: TxRequest<'_, '_, CwEvmTypes, AaEnvelope>,
    ) -> HandlerResult<TxResult<CwEvmTypes>> {
        self.0.execute(req)
    }
}

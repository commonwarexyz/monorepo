//! Validate host handlers at the evm2 registry boundary.

use super::{BASE_GAS, DATA_FLOOR_PER_BYTE, access::MissingList};
use crate::{
    CwEvmTypes, CwTxEnvelope,
    tx::{CustomEnvelope, custom_type},
};
use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Typed2718 as _;
use evm2::{
    ethereum::{
        validate_block_gas_limit, validate_chain_id, validate_floor_gas, validate_tx_gas_limit_cap,
    },
    evm::TxResult,
    registry::{HandlerError, HandlerResult, TxHandler, TxRegistry, TxRequest},
};

/// Installs handlers for chain-specific EIP-2718 transaction types.
pub struct ExtensionRegistry<'a>(pub(super) &'a mut TxRegistry<CwEvmTypes, TxResult<CwEvmTypes>>);

impl ExtensionRegistry<'_> {
    /// Register `handler` for a custom type. Use [`CwTxEnvelope::as_custom`] to
    /// extract its decoded payload.
    ///
    /// The registry binds the envelope to this revision, chain and gas
    /// budget. The handler authenticates the sender, consumes the nonce and
    /// pays for execution. Use [super::prepaid_handler] for standard evm2
    /// preparation or [super::with_paid_list] after custom prepayment.
    /// Both paths enforce the active access rule on the user call. Return
    /// through [super::CwHooks] to settle fees and credit the block tip.
    ///
    /// # Panics
    ///
    /// Panics if the host registers a reserved or previously registered type.
    pub fn register<T, H, F>(&mut self, ty: u8, extract: F, handler: H)
    where
        T: 'static,
        H: TxHandler<CwEvmTypes, T, TxResult<CwEvmTypes>> + Send + Sync + 'static,
        F: for<'a> Fn(&'a CwTxEnvelope) -> Option<&'a T> + Send + Sync + 'static,
    {
        assert!(custom_type(ty), "reserved transaction type {ty:#04x}");
        assert!(!self.0.contains(ty), "duplicate transaction type {ty:#04x}");
        self.0.register(ty, extract, Checked(handler));
    }
}

impl CustomEnvelope {
    pub(super) fn gas_floor(&self) -> u64 {
        BASE_GAS.max(self.encoded_len as u64 * DATA_FLOOR_PER_BYTE)
    }
}

struct Checked<H>(H);

impl<H> Checked<H> {
    fn check<T>(&self, req: &TxRequest<'_, '_, CwEvmTypes, T>) -> HandlerResult<u64> {
        let envelope = req.envelope;
        let active = req.host.block().ext.extension.map(|ext| ext.id);
        let custom = match envelope {
            CwTxEnvelope::Custom(custom) if active == Some(custom.extension_id) => custom,
            _ => return Err(HandlerError::UnsupportedTransactionType(envelope.ty())),
        };
        if req.host.block().ext.require_access_lists && envelope.access_list().is_none() {
            return Err(HandlerError::external(MissingList));
        }
        let version = req.host.version();
        let gas = envelope.gas_limit();
        let floor = custom.gas_floor();
        validate_chain_id(version, envelope.chain_id(), false)?;
        validate_tx_gas_limit_cap(version, gas)?;
        validate_block_gas_limit(version, gas, req.host.block().gas_limit)?;
        validate_floor_gas(gas, floor)?;
        Ok(floor)
    }
}

impl<T, H: TxHandler<CwEvmTypes, T, TxResult<CwEvmTypes>>>
    TxHandler<CwEvmTypes, T, TxResult<CwEvmTypes>> for Checked<H>
{
    fn validate(&self, req: TxRequest<'_, '_, CwEvmTypes, T>) -> HandlerResult<()> {
        req.host.ext_mut().signing_keys.clear();
        req.host.ext_mut().key_hint = None;
        self.check(&req)?;

        // Record only the signing words touched by preparation. The EVM
        // discards its transaction journal as soon as validation returns.
        req.host.ext_mut().admitting = true;
        let result = self.0.validate(TxRequest {
            host: &mut *req.host,
            ..req
        });
        req.host.ext_mut().admitting = false;
        let mut keys = std::mem::take(&mut req.host.ext_mut().signing_keys);
        if let Err(err) = result {
            req.host.ext_mut().key_hint = None;
            return Err(err);
        }
        for key in &mut keys {
            key.after = req
                .host
                .state()
                .get_storage(&key.address, &key.slot)
                .expect("signing key loaded during validation");
        }
        req.host.ext_mut().signing_keys = keys;
        Ok(())
    }

    fn execute(
        &self,
        req: TxRequest<'_, '_, CwEvmTypes, T>,
    ) -> HandlerResult<TxResult<CwEvmTypes>> {
        let floor = self.check(&req)?;
        let limit = req.envelope.gas_limit();
        let result = self.0.execute(req)?;
        if !(floor..=limit).contains(&result.tx_gas_used()) {
            return Err(HandlerError::Fatal(
                "host handler returned invalid gas usage".into(),
            ));
        }
        Ok(result)
    }
}

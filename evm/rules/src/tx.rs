//! Core `evm2` type definitions (`CwEvmTypes`), transaction envelope (`CwTxEnvelope`),
//! and pure per-transaction authorization context (`TxAuthContext`).

use crate::{
    FeePolicy,
    evm::{ExtensionRegistry, MAX_TX_BYTES},
};
use alloy_consensus::Transaction;
use alloy_eips::{eip2718::Typed2718, eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{Address, B256, Bytes, Selector, TxKind, U256, address, map::B256Map};
use evm2::{BaseEvmConfigSelector, Evm, EvmTypesHost, SpecId, ethereum::TxEnvelope};
use std::{num::NonZeroU16, sync::Arc};

/// EIP-2718 transaction type byte for unified Native AA / Post-Quantum transactions.
pub const TX_AA_NATIVE_TYPE: u8 = 0x7a;

/// Internal sentinel address whose transient storage tracks newly staged `CodeQmdb` key blobs
/// inside a transaction so reverting frames roll back key registrations automatically.
pub const KEY_BLOB_TSTORE_ADDR: Address = address!("00000000000000000000000000000000000002ff");

/// Authorization role of the currently executing transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum TxAuthRole {
    /// One or more full-access keys.
    #[default]
    FullAccess = 0,
    /// Scoped `FunctionCall` session key.
    FunctionCall = 1,
    /// A validator can publish its own voting keys or signal upgrade readiness
    /// through the fee-free epoch submission. This grants no wallet authority.
    VoteKeys = 2,
}

/// Authorization reported by `txAuth()` for the current transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxAuthContext {
    /// Authorization role of the signing key(s).
    pub role: TxAuthRole,
    /// Signing slot. A multisignature or validator submission reports zero.
    pub key_slot: u16,
    /// Whether the transaction was authorized strictly by post-quantum key(s).
    pub is_pq: bool,
    /// Total verified post-quantum `FullAccess` weight for this transaction.
    pub pq_verified_weight: u16,
}

/// An independent nonce counter inside a contract. A handler checks and
/// increments this counter once per included call, including a failed call.
/// All transactions using one sender and index must share the same slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonceSlot {
    /// Queue index. Zero belongs to the sender's account nonce.
    pub index: NonZeroU16,
    /// Contract holding both the counter and the optional spending limit.
    pub address: Address,
    /// Word containing the next nonce as an unsigned 64-bit value.
    pub nonce: U256,
    /// Optional wei budget shared by the outstanding calls on this counter.
    pub allowance: Option<U256>,
}

/// A host-defined EIP-2718 envelope. The same decoded fields feed admission,
/// execution and the checks performed by other validators.
pub trait CustomTransaction: Transaction {
    /// Use a storage counter in place of the ordinary account nonce.
    fn nonce_slot(&self) -> Option<NonceSlot> {
        None
    }

    /// Name state read by authorization before the user call. The sender,
    /// nonce and allowance are loaded automatically. Derive these reads from
    /// bounded fields before doing any work for an unauthenticated sender.
    /// The optional key hint may come from another credential or branch.
    /// It can add reads but must never replace a live authorization check.
    fn authorization(
        &self,
        _sender: Address,
        _hint: Option<B256>,
        _read: &mut dyn FnMut(Address, U256),
    ) {
    }
}

/// Host code selected for one protocol revision. Give every change in
/// decoding, authorization or execution a distinct, stable identifier.
/// The same implementation must be installed on validators and replay hosts.
#[derive(Clone, Copy, Debug)]
pub struct Extension {
    /// Consensus identifier of the implementation and its parameters.
    pub id: B256,
    /// Consume a canonical envelope including its type byte. Bind its sender
    /// and every signed field to the chain here or in the installed handler.
    pub decode: fn(&mut &[u8], u64) -> Result<(Arc<dyn CustomTransaction>, Address), String>,
    /// Install typed handlers for custom formats and chain precompiles.
    pub configure: fn(&mut ExtensionRegistry<'_>, &mut evm2::precompiles::Precompiles<CwEvmTypes>),
}

/// Returns whether `ty` is available to a chain-specific EIP-2718 format.
pub const fn custom_type(ty: u8) -> bool {
    ty > 4 && ty <= 0x7f
}

impl Extension {
    /// Decode one complete custom transaction for `chain` and recover its sender.
    pub fn decode_custom(&self, raw: &[u8], chain: u64) -> Result<(CwTxEnvelope, Address), String> {
        if raw.is_empty() || raw.len() > MAX_TX_BYTES || !custom_type(raw[0]) {
            return Err("invalid custom transaction type or length".into());
        }
        let mut remaining = raw;
        let (tx, sender) = (self.decode)(&mut remaining, chain)?;
        if !remaining.is_empty() || tx.ty() != raw[0] || tx.chain_id() != Some(chain) {
            return Err("custom transaction has trailing bytes or the wrong type or chain".into());
        }
        Ok((
            CwTxEnvelope::Custom(CustomEnvelope {
                tx,
                encoded_len: raw.len(),
                extension_id: self.id,
            }),
            sender,
        ))
    }
}

impl PartialEq for Extension {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Extension {}

/// Protocol settings used when executing a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CwBlockEnv {
    /// Epoch encoded in the header.
    pub epoch: u64,
    /// Chain-wide gas per new state byte. Zero keeps Osaka pricing.
    pub state_gas_per_byte: u16,
    /// Fee settlement policy selected for this block.
    pub fee_policy: FeePolicy,
    /// Optional host code selected by the parent block.
    pub extension: Option<Extension>,
}

impl Default for CwBlockEnv {
    fn default() -> Self {
        Self {
            epoch: 0,
            state_gas_per_byte: 0,
            fee_policy: FeePolicy::default(),
            extension: Some(crate::aa::NATIVE_AA),
        }
    }
}

/// Transaction-local work that must be resolved before accepting a block.
#[derive(Clone, Debug, Default)]
pub struct CwEvmExt {
    /// Content-addressed key blobs staged during the current transaction; liveness is gated by
    /// journaled transient storage under [`KEY_BLOB_TSTORE_ADDR`] so frame reverts discard them.
    pub staged_key_blobs: B256Map<Bytes>,
    pub(crate) witnesses: crate::aa::verification::WitnessSource,
    pub(crate) admitting: bool,
    pub(crate) signing_keys: Vec<crate::SigningKey>,
    pub(crate) key_hint: Option<B256>,
    // AA writes bypass SSTORE. Preparation and the reversible manager call
    // settle these charges separately at their respective rollback boundaries.
    pub(crate) native_state_gas: u64,
}

/// Per-transaction result extensions returned cleanly from `evm.transact(...)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CwTxResultExt {
    /// Priority fee (tip) accumulated for end-of-block beneficiary/treasury credit.
    pub priority_fee: U256,
    /// Distinct account manager slots loaded by native wallet authorization
    /// before the user call. Zero for transactions without wallet authorization.
    pub authorization_slots: usize,
    /// New `CodeQmdb` key blobs committed by this transaction (surviving frame reverts).
    pub new_key_blobs: Vec<(B256, Bytes)>,
}

/// A transaction decoded by an installed [`Extension`].
#[derive(Clone, Debug)]
pub struct CustomEnvelope {
    tx: Arc<dyn CustomTransaction>,
    pub(crate) encoded_len: usize,
    pub(crate) extension_id: B256,
}

/// Transaction envelope executed by `CwEvmTypes`.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum CwTxEnvelope {
    /// Unsigned input from an RPC simulator. Validators install no handlers
    /// for these types, even when the caller supplies a recovered address.
    Call(TxEnvelope),
    /// A chain-specific EIP-2718 envelope decoded by the active extension.
    Custom(CustomEnvelope),
}

impl From<TxEnvelope> for CwTxEnvelope {
    fn from(tx: TxEnvelope) -> Self {
        Self::Call(tx)
    }
}

impl From<crate::aa::TxAaNative> for CwTxEnvelope {
    fn from(tx: crate::aa::TxAaNative) -> Self {
        Self::Custom(CustomEnvelope {
            encoded_len: 1 + alloy_rlp::Encodable::length(&tx),
            extension_id: crate::aa::NATIVE_AA.id,
            tx: Arc::new(crate::aa::tx::AaEnvelope::from(tx)),
        })
    }
}

impl Typed2718 for CwTxEnvelope {
    fn ty(&self) -> u8 {
        match self {
            Self::Call(tx) => tx.ty(),
            Self::Custom(tx) => tx.tx.ty(),
        }
    }
}

impl Transaction for CwTxEnvelope {
    fn chain_id(&self) -> Option<u64> {
        match self {
            Self::Call(tx) => tx.chain_id(),
            Self::Custom(tx) => tx.tx.chain_id(),
        }
    }

    fn nonce(&self) -> u64 {
        match self {
            Self::Call(tx) => tx.nonce(),
            Self::Custom(tx) => tx.tx.nonce(),
        }
    }

    fn gas_limit(&self) -> u64 {
        match self {
            Self::Call(tx) => tx.gas_limit(),
            Self::Custom(tx) => tx.tx.gas_limit(),
        }
    }

    fn gas_price(&self) -> Option<u128> {
        match self {
            Self::Call(tx) => tx.gas_price(),
            Self::Custom(tx) => tx.tx.gas_price(),
        }
    }

    fn max_fee_per_gas(&self) -> u128 {
        match self {
            Self::Call(tx) => tx.max_fee_per_gas(),
            Self::Custom(tx) => tx.tx.max_fee_per_gas(),
        }
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        match self {
            Self::Call(tx) => tx.max_priority_fee_per_gas(),
            Self::Custom(tx) => tx.tx.max_priority_fee_per_gas(),
        }
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        match self {
            Self::Call(tx) => tx.max_fee_per_blob_gas(),
            Self::Custom(tx) => tx.tx.max_fee_per_blob_gas(),
        }
    }

    fn priority_fee_or_price(&self) -> u128 {
        match self {
            Self::Call(tx) => tx.priority_fee_or_price(),
            Self::Custom(tx) => tx.tx.priority_fee_or_price(),
        }
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        match self {
            Self::Call(tx) => tx.effective_gas_price(base_fee),
            Self::Custom(tx) => tx.tx.effective_gas_price(base_fee),
        }
    }

    fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        match self {
            Self::Call(tx) => tx.effective_tip_per_gas(base_fee),
            Self::Custom(tx) => tx.tx.effective_tip_per_gas(base_fee),
        }
    }

    fn is_dynamic_fee(&self) -> bool {
        match self {
            Self::Call(tx) => tx.is_dynamic_fee(),
            Self::Custom(tx) => tx.tx.is_dynamic_fee(),
        }
    }

    fn kind(&self) -> TxKind {
        match self {
            Self::Call(tx) => tx.kind(),
            Self::Custom(tx) => tx.tx.kind(),
        }
    }

    fn is_create(&self) -> bool {
        match self {
            Self::Call(tx) => tx.is_create(),
            Self::Custom(tx) => tx.tx.is_create(),
        }
    }

    fn to(&self) -> Option<Address> {
        match self {
            Self::Call(tx) => tx.to(),
            Self::Custom(tx) => tx.tx.to(),
        }
    }

    fn value(&self) -> U256 {
        match self {
            Self::Call(tx) => tx.value(),
            Self::Custom(tx) => tx.tx.value(),
        }
    }

    fn input(&self) -> &Bytes {
        match self {
            Self::Call(tx) => tx.input(),
            Self::Custom(tx) => tx.tx.input(),
        }
    }

    fn function_selector(&self) -> Option<&Selector> {
        match self {
            Self::Call(tx) => tx.function_selector(),
            Self::Custom(tx) => tx.tx.function_selector(),
        }
    }

    fn access_list(&self) -> Option<&AccessList> {
        match self {
            Self::Call(tx) => tx.access_list(),
            Self::Custom(tx) => tx.tx.access_list(),
        }
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        match self {
            Self::Call(tx) => tx.blob_versioned_hashes(),
            Self::Custom(tx) => tx.tx.blob_versioned_hashes(),
        }
    }

    fn blob_count(&self) -> Option<u64> {
        match self {
            Self::Call(tx) => tx.blob_count(),
            Self::Custom(tx) => tx.tx.blob_count(),
        }
    }

    fn blob_gas_used(&self) -> Option<u64> {
        match self {
            Self::Call(tx) => tx.blob_gas_used(),
            Self::Custom(tx) => tx.tx.blob_gas_used(),
        }
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        match self {
            Self::Call(tx) => tx.authorization_list(),
            Self::Custom(tx) => tx.tx.authorization_list(),
        }
    }

    fn authorization_count(&self) -> Option<u64> {
        match self {
            Self::Call(tx) => tx.authorization_count(),
            Self::Custom(tx) => tx.tx.authorization_count(),
        }
    }
}

impl CwTxEnvelope {
    /// Host-defined transaction, if this envelope uses an extension.
    pub fn custom(&self) -> Option<&dyn CustomTransaction> {
        match self {
            Self::Custom(envelope) => Some(envelope.tx.as_ref()),
            Self::Call(_) => None,
        }
    }

    /// Counter and spending limit chosen by the signed envelope.
    pub fn nonce_slot(&self) -> Option<NonceSlot> {
        self.custom().and_then(CustomTransaction::nonce_slot)
    }

    /// Queue shared by transactions that spend the same nonce.
    pub fn nonce_key(&self) -> u16 {
        self.nonce_slot().map_or(0, |slot| slot.index.get())
    }

    /// Typed extractor for use with the host's evm2 registry.
    pub fn as_custom<T: Transaction>(&self) -> Option<&T> {
        let Self::Custom(tx) = self else { return None };
        (tx.tx.as_ref() as &dyn std::any::Any).downcast_ref()
    }

    /// Extracts a Native AA / Post-Quantum (`0x7a`) transaction reference.
    pub fn as_aa_native(&self) -> Option<&crate::aa::TxAaNative> {
        self.as_aa_envelope()
            .map(crate::aa::tx::AaEnvelope::transaction)
    }

    pub(crate) fn as_aa_envelope(&self) -> Option<&crate::aa::tx::AaEnvelope> {
        self.as_custom()
    }
}

/// Custom `evm2` type family for Commonware EVM chains.
#[derive(Clone, Copy, Debug)]
pub struct CwEvmTypes;

impl EvmTypesHost for CwEvmTypes {
    type ConfigSelector = BaseEvmConfigSelector;
    type SpecId = SpecId;
    type Tx = CwTxEnvelope;
    type EvmExt = CwEvmExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = TxAuthContext;
    type TxResultExt = CwTxResultExt;
    type BlockEnvExt = CwBlockEnv;
    type Host<'a> = Evm<'a, Self>;
}

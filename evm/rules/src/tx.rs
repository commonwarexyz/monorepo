//! Core `evm2` type definitions (`CwEvmTypes`), transaction envelope (`CwTxEnvelope`),
//! and pure per-transaction authorization context (`TxAuthContext`).

use alloy_consensus::{
    SignableTransaction as _, Transaction, TxEip1559, TxEip2930, TxLegacy,
    transaction::TxEip4844Variant,
};
use alloy_eips::{eip2718::Typed2718, eip2930::AccessList, eip7702::SignedAuthorization};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, map::B256Map};
use evm2::{
    BaseEvmConfigSelector, Evm, EvmTypesHost, SpecId,
    ethereum::{LazyTxEip7702, TxEnvelope},
};

/// Half of the secp256k1 curve order `n` (EIP-2 canonical low-s upper bound).
pub const SECP256K1_HALF_N: U256 = U256::from_be_bytes([
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
]);

/// Recovers the secp256k1 sender of a standard EIP-2718 Ethereum transaction envelope using
/// `evm2`'s built-in secp256k1 backend, enforcing EIP-2 low-s non-malleability.
pub fn recover_eth_tx_sender(envelope: &alloy_consensus::TxEnvelope) -> Result<Address, String> {
    let sig = envelope.signature();
    if sig.s() > SECP256K1_HALF_N || sig.s().is_zero() || sig.r().is_zero() {
        return Err("non-canonical secp256k1 signature (EIP-2 low-s)".into());
    }
    let sig_hash = match envelope {
        alloy_consensus::TxEnvelope::Legacy(signed) => signed.tx().signature_hash(),
        alloy_consensus::TxEnvelope::Eip2930(signed) => signed.tx().signature_hash(),
        alloy_consensus::TxEnvelope::Eip1559(signed) => signed.tx().signature_hash(),
        alloy_consensus::TxEnvelope::Eip4844(signed) => signed.tx().signature_hash(),
        alloy_consensus::TxEnvelope::Eip7702(signed) => signed.tx().signature_hash(),
    };
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(&sig.r().to_be_bytes::<32>());
    sig_bytes[32..64].copy_from_slice(&sig.s().to_be_bytes::<32>());
    let recid = u8::from(sig.v());
    let recovered_word = evm2::precompiles::crypto()
        .secp256k1_ecrecover(&sig_bytes, recid, &sig_hash.0)
        .map_err(|_| "secp256k1 ecrecover failed".to_string())?;
    Ok(Address::from_word(recovered_word.into()))
}

/// EIP-2718 transaction type byte for unified Native AA / Post-Quantum transactions.
pub const TX_AA_NATIVE_TYPE: u8 = 0x7a;

/// Internal sentinel address whose transient storage tracks newly staged `CodeQmdb` key blobs
/// inside a transaction so reverting frames roll back key registrations automatically.
pub const KEY_BLOB_TSTORE_ADDR: Address = address!("00000000000000000000000000000000000002ff");

/// Authorization role of the currently executing transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum TxAuthRole {
    /// Full-access key (or implicit classical secp256k1 key).
    #[default]
    FullAccess = 0,
    /// Scoped `FunctionCall` session key.
    FunctionCall = 1,
}

/// Authorization reported by `txAuth()` for the current transaction.
/// A standard Ethereum transaction uses the default context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxAuthContext {
    /// Authorization role of the signing key(s).
    pub role: TxAuthRole,
    /// Signing slot. Ethereum, implicit and multisig transactions report zero.
    pub key_slot: u16,
    /// Whether the transaction was authorized strictly by post-quantum key(s).
    pub is_pq: bool,
    /// Total verified post-quantum `FullAccess` weight for this transaction.
    pub pq_verified_weight: u16,
}

/// Consensus inputs for the staking registry and state creation charges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CwBlockEnv {
    /// Epoch encoded in the header.
    pub epoch: u64,
    /// Chain-wide gas per new state byte. Zero keeps Osaka pricing.
    pub state_gas_per_byte: u16,
}

/// Transaction-local work that must be resolved before accepting a block.
#[derive(Clone, Debug, Default)]
pub struct CwEvmExt {
    /// Content-addressed key blobs staged during the current transaction; liveness is gated by
    /// journaled transient storage under [`KEY_BLOB_TSTORE_ADDR`] so frame reverts discard them.
    pub staged_key_blobs: B256Map<Bytes>,
    pub(crate) witnesses: crate::aa::verification::WitnessSource,
    // AA writes bypass SSTORE. Preparation and the reversible manager call
    // settle these charges separately at their respective rollback boundaries.
    pub(crate) native_state_gas: u64,
}

/// Per-transaction result extensions returned cleanly from `evm.transact(...)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CwTxResultExt {
    /// Priority fee (tip) accumulated for end-of-block beneficiary/treasury credit.
    pub priority_fee: U256,
    /// New `CodeQmdb` key blobs committed by this transaction (surviving frame reverts).
    pub new_key_blobs: Vec<(B256, Bytes)>,
}

/// Transaction envelope executed by `CwEvmTypes`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum CwTxEnvelope {
    /// Standard Ethereum EIP-2718 envelope (`0x00`, `0x01`, `0x02`, `0x03`, `0x04`).
    Ethereum(TxEnvelope),
    /// Unified Native AA / Post-Quantum transaction (`0x7a`).
    AaNative(crate::aa::tx::AaEnvelope),
}

impl From<TxEnvelope> for CwTxEnvelope {
    fn from(tx: TxEnvelope) -> Self {
        Self::Ethereum(tx)
    }
}

impl From<crate::aa::TxAaNative> for CwTxEnvelope {
    fn from(tx: crate::aa::TxAaNative) -> Self {
        Self::AaNative(tx.into())
    }
}

impl Typed2718 for CwTxEnvelope {
    fn ty(&self) -> u8 {
        match self {
            Self::Ethereum(tx) => tx.ty(),
            Self::AaNative(tx) => tx.ty(),
        }
    }
}

impl Transaction for CwTxEnvelope {
    fn chain_id(&self) -> Option<u64> {
        match self {
            Self::Ethereum(tx) => tx.chain_id(),
            Self::AaNative(tx) => Some(tx.chain_id),
        }
    }

    fn nonce(&self) -> u64 {
        match self {
            Self::Ethereum(tx) => tx.nonce(),
            Self::AaNative(tx) => tx.nonce,
        }
    }

    fn gas_limit(&self) -> u64 {
        match self {
            Self::Ethereum(tx) => tx.gas_limit(),
            Self::AaNative(tx) => tx.gas_limit,
        }
    }

    fn gas_price(&self) -> Option<u128> {
        match self {
            Self::Ethereum(tx) => tx.gas_price(),
            Self::AaNative(_) => None,
        }
    }

    fn max_fee_per_gas(&self) -> u128 {
        match self {
            Self::Ethereum(tx) => tx.max_fee_per_gas(),
            Self::AaNative(tx) => tx.max_fee_per_gas,
        }
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        match self {
            Self::Ethereum(tx) => tx.max_priority_fee_per_gas(),
            Self::AaNative(tx) => Some(tx.max_priority_fee_per_gas),
        }
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        match self {
            Self::Ethereum(tx) => tx.max_fee_per_blob_gas(),
            Self::AaNative(_) => None,
        }
    }

    fn priority_fee_or_price(&self) -> u128 {
        match self {
            Self::Ethereum(tx) => tx.priority_fee_or_price(),
            Self::AaNative(tx) => tx.max_priority_fee_per_gas,
        }
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        match self {
            Self::Ethereum(tx) => tx.effective_gas_price(base_fee),
            Self::AaNative(tx) => base_fee.map_or(tx.max_fee_per_gas, |bf| {
                let bf = u128::from(bf);
                let tip = tx
                    .max_priority_fee_per_gas
                    .min(tx.max_fee_per_gas.saturating_sub(bf));
                bf.saturating_add(tip)
            }),
        }
    }

    fn is_dynamic_fee(&self) -> bool {
        match self {
            Self::Ethereum(tx) => tx.is_dynamic_fee(),
            Self::AaNative(_) => true,
        }
    }

    fn kind(&self) -> TxKind {
        match self {
            Self::Ethereum(tx) => tx.kind(),
            Self::AaNative(tx) => tx.to,
        }
    }

    fn is_create(&self) -> bool {
        match self {
            Self::Ethereum(tx) => tx.is_create(),
            Self::AaNative(tx) => matches!(tx.to, TxKind::Create),
        }
    }

    fn value(&self) -> U256 {
        match self {
            Self::Ethereum(tx) => tx.value(),
            Self::AaNative(tx) => tx.value,
        }
    }

    fn input(&self) -> &Bytes {
        match self {
            Self::Ethereum(tx) => tx.input(),
            Self::AaNative(tx) => &tx.data,
        }
    }

    fn access_list(&self) -> Option<&AccessList> {
        match self {
            Self::Ethereum(tx) => tx.access_list(),
            Self::AaNative(tx) => Some(&tx.access_list),
        }
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        match self {
            Self::Ethereum(tx) => tx.blob_versioned_hashes(),
            Self::AaNative(_) => None,
        }
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        match self {
            Self::Ethereum(tx) => tx.authorization_list(),
            Self::AaNative(_) => None,
        }
    }
}

impl CwTxEnvelope {
    /// Extracts a legacy (`0x00`) transaction reference.
    pub const fn as_legacy(&self) -> Option<&TxLegacy> {
        match self {
            Self::Ethereum(tx) => tx.as_legacy(),
            Self::AaNative(_) => None,
        }
    }

    /// Extracts an EIP-2930 (`0x01`) transaction reference.
    pub const fn as_eip2930(&self) -> Option<&TxEip2930> {
        match self {
            Self::Ethereum(tx) => tx.as_eip2930(),
            Self::AaNative(_) => None,
        }
    }

    /// Extracts an EIP-1559 (`0x02`) transaction reference.
    pub const fn as_eip1559(&self) -> Option<&TxEip1559> {
        match self {
            Self::Ethereum(tx) => tx.as_eip1559(),
            Self::AaNative(_) => None,
        }
    }

    /// Extracts an EIP-4844 (`0x03`) transaction reference.
    pub const fn as_eip4844(&self) -> Option<&TxEip4844Variant> {
        match self {
            Self::Ethereum(tx) => tx.as_eip4844(),
            Self::AaNative(_) => None,
        }
    }

    /// Extracts an EIP-7702 (`0x04`) transaction reference.
    pub const fn as_eip7702(&self) -> Option<&LazyTxEip7702> {
        match self {
            Self::Ethereum(tx) => tx.as_eip7702(),
            Self::AaNative(_) => None,
        }
    }

    /// Extracts a Native AA / Post-Quantum (`0x7a`) transaction reference.
    pub const fn as_aa_native(&self) -> Option<&crate::aa::TxAaNative> {
        match self.as_aa_envelope() {
            Some(envelope) => Some(envelope.transaction()),
            None => None,
        }
    }

    pub(crate) const fn as_aa_envelope(&self) -> Option<&crate::aa::tx::AaEnvelope> {
        match self {
            Self::AaNative(tx) => Some(tx),
            Self::Ethereum(_) => None,
        }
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

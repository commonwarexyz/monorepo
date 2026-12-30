//! Unified `0x7a` (`TxAaNative`) transaction envelope, non-malleable signing digest,
//! counterfactual PQ-from-Block-0 [`BootstrapSpec`], and `evm2` execution handler.

use crate::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, TxAuthContext, TxAuthRole,
    aa::{
        crypto::{
            DOMAIN_AA_TX, DOMAIN_PQ_ADDR, KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS,
            KeyType, MAX_SIGNATURE_LEN, decode_key_blob, encode_key_blob, key_blob_id,
            verify_signature,
        },
        probe::{self, ProbeSignatures},
        storage::{
            AccountMeta, KeySlotMeta, load_key_blob, read_account_meta, read_key_escrow,
            read_key_id, read_key_meta, read_key_selectors, read_key_target, read_nonce_2d,
            selector_allowed, stage_key_blob, write_account_meta, write_active_key_id,
            write_key_escrow, write_key_id, write_key_meta, write_nonce_2d,
        },
        wots,
    },
    evm::CwHooks,
    tx::TX_AA_NATIVE_TYPE,
};
use alloy_eips::{eip2718::Typed2718, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, TxKind, U256, keccak256};
use alloy_rlp::{Decodable, Encodable as _, Header, RlpDecodable, RlpEncodable};
use evm2::{
    AnyError, Evm,
    env::TxEnvExt,
    ethereum::{
        access_list_counts, effective_gas_price, execute_initial_frame, initial_gas_and_reservoir,
        intrinsic_and_floor_gas, prepare_initial_frame, validate_block_gas_limit,
        validate_chain_id, validate_create_initcode, validate_execution_gas_limit_cap,
        validate_floor_gas, validate_gas_price, validate_intrinsic_gas,
        validate_nonce_not_overflow, validate_priority_fee, validate_tx_gas_limit_cap,
        warm_access_list, warm_base_accounts,
    },
    evm::{
        TxResult,
        handler::{GasSettlement, TxHandlerHooks as _},
    },
    interpreter::GasTracker,
    registry::{HandlerError, HandlerResult, TxRequest},
};
use std::collections::BTreeSet;

/// Maximum number of co-signers permitted in a single `0x7a` multisig transaction.
pub const MAX_AA_SIGNERS: usize = 16;

/// Maximum number of initial keys permitted in a counterfactual [`BootstrapSpec`].
pub const MAX_BOOTSTRAP_KEYS: usize = 16;

/// Strongly-typed AA transaction execution errors (downcastable from [`HandlerError::External`]).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AaError {
    /// Classical ECDSA is disabled (account is PQ-frozen or requires `threshold > 1`).
    #[error("classical ECDSA disabled: account is PQ-frozen or requires multisig threshold > 1")]
    ClassicalFrozen,
    /// Required `CodeQmdb` key blob was not found.
    #[error("AA key blob not found in CodeQmdb: {0}")]
    KeyBlobNotFound(B256),
    /// Invalid AA transaction structure, scope, or signature.
    #[error("invalid AA transaction: {0}")]
    Invalid(String),
}

impl AaError {
    /// Wraps this error into `evm2`'s [`HandlerError::External`].
    pub fn into_handler_err(self) -> HandlerError {
        HandlerError::External(AnyError::new(self))
    }
}

/// Authorization mode byte on [`TxAaNative`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AaAuthMode {
    /// Registered `IAccountManager (0x201)` key slot(s): single key, M-of-N multisig, or
    /// `FunctionCall` session key.
    Registered = 0x00,
    /// Implicit classical secp256k1 key (standard Ethereum EOA key; rejected once frozen
    /// or once `threshold > 1`).
    ImplicitSecp256k1 = 0x01,
    /// Counterfactual PQ-from-Block-0 atomic account activation + first execution.
    BootstrapPq = 0x02,
    /// A WOTS+C full-access call on one independent payment lane.
    WotsC = 0x03,
}

impl AaAuthMode {
    /// Parses a `u8` mode byte.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Registered),
            0x01 => Some(Self::ImplicitSecp256k1),
            0x02 => Some(Self::BootstrapPq),
            0x03 => Some(Self::WotsC),
            _ => None,
        }
    }
}

/// One co-signer witness attached to [`TxAaNative`].
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct AaSignerWitness {
    /// Key slot ID (`0` for `ImplicitSecp256k1`, `1..=65535` for registered or bootstrap slot).
    pub key_slot: u16,
    /// Raw signature bytes formatted according to the slot's [`KeyType`].
    pub signature: Bytes,
}

/// Initial key entry inside a counterfactual [`BootstrapSpec`].
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BootstrapKey {
    /// Cryptographic algorithm (`KeyType as u8`).
    pub key_type: u8,
    /// Raw public key bytes.
    pub pubkey: Bytes,
    /// `FullAccess` multisig weight (`>= 1`).
    pub weight: u16,
}

/// Counterfactual PQ-from-Block-0 account specification committed to in the account's address.
///
/// The account's deterministic address is `keccak256(DOMAIN_PQ_ADDR || rlp(spec))[12..32]`.
/// Users can receive ETH/ERC-20 tokens at this address before Block 0 and atomically activate
/// their PQ keys + execute their first transaction in one owner-signed `0x7a` `BootstrapPq` tx.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable)]
pub struct BootstrapSpec {
    /// Domain/user salt for unique counterfactual addresses.
    pub salt: B256,
    /// Required `FullAccess` weight threshold (`>= 1`).
    pub threshold: u16,
    /// Initial `FullAccess` keys (assigned slots `1..=keys.len()`).
    pub keys: Vec<BootstrapKey>,
}

// Both envelopes end with a bounded list. Check the count while decoding so
// short entries cannot force allocation for every item in a hostile payload.
fn decode_tail<T: Decodable>(fields: &mut &[u8], limit: usize) -> alloy_rlp::Result<Vec<T>> {
    let mut list = Header::decode_bytes(fields, true)?;
    if !fields.is_empty() {
        return Err(alloy_rlp::Error::UnexpectedLength);
    }
    let mut entries = Vec::new();
    while !list.is_empty() {
        if entries.len() == limit {
            return Err(alloy_rlp::Error::Custom("too many AA entries"));
        }
        entries.push(T::decode(&mut list)?);
    }
    Ok(entries)
}

impl Decodable for BootstrapSpec {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let fields = &mut Header::decode_bytes(buf, true)?;
        Ok(Self {
            salt: B256::decode(fields)?,
            threshold: u16::decode(fields)?,
            keys: decode_tail(fields, MAX_BOOTSTRAP_KEYS)?,
        })
    }
}

struct VerifiedKey {
    kind: KeyType,
    blob: Bytes,
    weight: u16,
    first: Option<wots::Advance>,
}

struct VerifiedBootstrap {
    keys: Vec<VerifiedKey>,
    total: u16,
    signed: u16,
    gas: u64,
}

impl BootstrapSpec {
    /// RLP-encodes this bootstrap spec.
    pub fn to_rlp_bytes(&self) -> Bytes {
        let mut out = Vec::new();
        self.encode(&mut out);
        Bytes::from(out)
    }

    /// Decodes a [`BootstrapSpec`] from RLP bytes, rejecting trailing bytes.
    pub fn from_rlp_bytes(raw: &[u8]) -> Result<Self, String> {
        let mut slice = raw;
        let spec =
            Self::decode(&mut slice).map_err(|e| format!("invalid BootstrapSpec RLP: {e}"))?;
        if !slice.is_empty() {
            return Err("trailing bytes in BootstrapSpec RLP".into());
        }
        Ok(spec)
    }

    /// Derives the deterministic counterfactual PQ-from-Block-0 Ethereum address for this spec.
    pub fn compute_address(&self) -> Address {
        let rlp = self.to_rlp_bytes();
        let mut buf = Vec::with_capacity(DOMAIN_PQ_ADDR.len() + rlp.len());
        buf.extend_from_slice(DOMAIN_PQ_ADDR);
        buf.extend_from_slice(&rlp);
        let hash = keccak256(&buf);
        Address::from_slice(&hash[12..32])
    }

    fn verify(
        &self,
        digest: B256,
        signers: &[AaSignerWitness],
        mut cache: Option<&mut ProbeSignatures>,
    ) -> Result<VerifiedBootstrap, String> {
        if self.keys.is_empty() || self.keys.len() > MAX_BOOTSTRAP_KEYS {
            return Err("invalid BootstrapSpec key count".into());
        }
        if self.threshold == 0 {
            return Err("BootstrapSpec threshold must be >= 1".into());
        }
        let mut total_weight: u16 = 0;
        let mut seen_key_ids = BTreeSet::new();
        let mut validated_keys = Vec::with_capacity(self.keys.len());

        for k in &self.keys {
            let kt = KeyType::from_u8(k.key_type)
                .ok_or_else(|| format!("unsupported bootstrap key_type {}", k.key_type))?;
            if !kt.is_post_quantum() {
                return Err("BootstrapPq requires post-quantum keys".into());
            }
            if k.weight == 0 {
                return Err("bootstrap key weight must be >= 1".into());
            }
            let blob = encode_key_blob(kt, &k.pubkey).map_err(|e| e.to_string())?;
            let key_id = key_blob_id(&blob);
            if !seen_key_ids.insert(key_id) {
                return Err("duplicate public key in BootstrapSpec".into());
            }
            total_weight = total_weight
                .checked_add(k.weight)
                .ok_or_else(|| "bootstrap total weight overflow".to_string())?;
            validated_keys.push(VerifiedKey {
                kind: kt,
                blob,
                weight: k.weight,
                first: None,
            });
        }

        let mut signed_pq_weight: u16 = 0;
        let mut seen_slots = BTreeSet::new();
        let mut verify_gas: u64 = 0;

        for witness in signers {
            if witness.key_slot == 0
                || usize::from(witness.key_slot) > validated_keys.len()
                || !seen_slots.insert(witness.key_slot)
            {
                return Err("invalid bootstrap witness slot".into());
            }
            let idx = usize::from(witness.key_slot) - 1;
            let key = &mut validated_keys[idx];
            verify_gas = verify_gas.saturating_add(key.kind.verify_gas());
            key.first = probe::verify(
                cache.as_deref_mut(),
                digest,
                witness,
                || probe::Key::Blob(key.blob.clone()),
                || {
                    wots::verify_initial(
                        key.kind,
                        &self.keys[idx].pubkey,
                        digest,
                        &witness.signature,
                    )
                },
            )
            .map_err(|e| e.to_string())?;
            signed_pq_weight = signed_pq_weight
                .checked_add(key.weight)
                .ok_or_else(|| "bootstrap signed weight overflow".to_string())?;
        }
        if signed_pq_weight < self.threshold {
            return Err("BootstrapPq witnesses must be PQ and meet threshold".into());
        }

        Ok(VerifiedBootstrap {
            keys: validated_keys,
            total: total_weight,
            signed: signed_pq_weight,
            gas: verify_gas,
        })
    }
}

/// Unified EIP-2718 `0x7a` Native Account Abstraction & Post-Quantum transaction.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable)]
pub struct TxAaNative {
    /// EIP-155 chain ID.
    pub chain_id: u64,
    /// Account address executing this transaction.
    pub sender: Address,
    /// Authorization mode encoded as an [`AaAuthMode`] byte.
    pub auth_mode: u8,
    /// Zero for the account nonce, a slot for a session or a one-based
    /// payment lane for [`AaAuthMode::WotsC`].
    pub nonce_key: u16,
    /// Transaction nonce for `(sender, nonce_key)`.
    pub nonce: u64,
    /// EIP-1559 max priority fee per gas (wei).
    pub max_priority_fee_per_gas: u128,
    /// EIP-1559 max fee per gas (wei).
    pub max_fee_per_gas: u128,
    /// Total gas limit.
    pub gas_limit: u64,
    /// Target address (`Call`) or contract creation (`Create`).
    pub to: TxKind,
    /// Native ETH value transferred (MUST be `0` for `FunctionCall` keys).
    pub value: U256,
    /// Calldata / initcode.
    pub data: Bytes,
    /// Optional EIP-2930 access list.
    pub access_list: AccessList,
    /// Reserved access enforcement mode (`0` only; non-zero rejected).
    pub access_mode: u8,
    /// RLP-encoded initial keys for bootstrap or the first payment on a WOTS+C lane.
    pub bootstrap_spec: Bytes,
    /// Co-signer witnesses sorted strictly ascending by `key_slot`.
    pub signers: Vec<AaSignerWitness>,
}

impl Decodable for TxAaNative {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let fields = &mut Header::decode_bytes(buf, true)?;
        Ok(Self {
            chain_id: u64::decode(fields)?,
            sender: Address::decode(fields)?,
            auth_mode: u8::decode(fields)?,
            nonce_key: u16::decode(fields)?,
            nonce: u64::decode(fields)?,
            max_priority_fee_per_gas: u128::decode(fields)?,
            max_fee_per_gas: u128::decode(fields)?,
            gas_limit: u64::decode(fields)?,
            to: TxKind::decode(fields)?,
            value: U256::decode(fields)?,
            data: Bytes::decode(fields)?,
            access_list: AccessList::decode(fields)?,
            access_mode: u8::decode(fields)?,
            bootstrap_spec: Bytes::decode(fields)?,
            signers: decode_tail(fields, MAX_AA_SIGNERS)?,
        })
    }
}

impl Typed2718 for TxAaNative {
    fn ty(&self) -> u8 {
        TX_AA_NATIVE_TYPE
    }
}

impl TxAaNative {
    /// Pool queues for WOTS+C are disjoint from account and session nonces.
    /// The upper half identifies the slot and the lower half its payment lane.
    pub fn pool_lane(&self) -> u32 {
        let slot = if self.is_wots_payment() {
            self.signers.first().map_or(0, |w| u32::from(w.key_slot))
        } else {
            0
        };
        (slot << 16) | u32::from(self.nonce_key)
    }

    /// Whether the transaction uses an independent WOTS+C nonce.
    pub const fn is_wots_payment(&self) -> bool {
        self.auth_mode == AaAuthMode::WotsC as u8
    }

    /// Encodes as an EIP-2718 typed transaction (`0x7a || rlp(self)`).
    pub fn encode_2718(&self) -> Bytes {
        let mut out = Vec::new();
        out.push(TX_AA_NATIVE_TYPE);
        self.encode(&mut out);
        Bytes::from(out)
    }

    /// Decodes an EIP-2718 typed `0x7a` transaction (`0x7a || rlp(self)`), rejecting trailing bytes.
    pub fn decode_2718(raw: &[u8]) -> Result<Self, String> {
        if raw.first().copied() != Some(TX_AA_NATIVE_TYPE) {
            return Err("missing 0x7a transaction type byte".into());
        }
        let mut slice = &raw[1..];
        let tx = Self::decode(&mut slice).map_err(|e| format!("invalid 0x7a RLP: {e}"))?;
        if !slice.is_empty() {
            return Err(format!("{} trailing bytes in 0x7a tx", slice.len()));
        }
        Ok(tx)
    }

    /// Computes the non-malleable domain-separated signing digest for this transaction.
    ///
    /// Commits to `DOMAIN_AA_TX`, every execution parameter, `auth_mode`, `keccak256(bootstrap_spec)`,
    /// AND the exact sorted list of `signer_slots` so no relayer or proposer can swap, reorder, or
    /// strip witnesses. Combined with canonical exact-consumption signature encodings, transaction
    /// hashes are non-malleable for deterministic signature schemes (Ed25519, RFC 6979 ECDSA,
    /// deterministic ML-DSA).
    pub fn signing_digest(&self) -> B256 {
        let mut al_rlp = Vec::new();
        self.access_list.encode(&mut al_rlp);

        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(DOMAIN_AA_TX);
        buf.extend_from_slice(&self.chain_id.to_be_bytes());
        buf.extend_from_slice(self.sender.as_slice());
        buf.push(self.auth_mode);
        buf.extend_from_slice(&self.nonce_key.to_be_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(&self.max_priority_fee_per_gas.to_be_bytes());
        buf.extend_from_slice(&self.max_fee_per_gas.to_be_bytes());
        buf.extend_from_slice(&self.gas_limit.to_be_bytes());
        match self.to {
            TxKind::Call(addr) => {
                buf.push(1);
                buf.extend_from_slice(addr.as_slice());
            }
            TxKind::Create => {
                buf.push(0);
            }
        }
        buf.extend_from_slice(&self.value.to_be_bytes::<32>());
        buf.extend_from_slice(keccak256(&self.data).as_slice());
        buf.extend_from_slice(keccak256(&al_rlp).as_slice());
        buf.push(self.access_mode);
        buf.extend_from_slice(keccak256(&self.bootstrap_spec).as_slice());
        buf.extend_from_slice(&(self.signers.len() as u16).to_be_bytes());
        for w in &self.signers {
            buf.extend_from_slice(&w.key_slot.to_be_bytes());
        }
        keccak256(&buf)
    }

    /// Computes EIP-2028 calldata gas and EIP-7623 floor tokens over `bootstrap_spec` and all
    /// signer witness bytes so witness payload bytes are never free block space.
    pub fn witness_data_gas(&self) -> (u64, u64) {
        let mut standard = 0u64;
        let mut floor_tokens = 0u64;
        let mut count_bytes = |bytes: &[u8]| {
            for &b in bytes {
                if b == 0 {
                    standard = standard.saturating_add(4);
                    floor_tokens = floor_tokens.saturating_add(1);
                } else {
                    standard = standard.saturating_add(16);
                    floor_tokens = floor_tokens.saturating_add(4);
                }
            }
        };
        count_bytes(&self.bootstrap_spec);
        for w in &self.signers {
            count_bytes(&w.signature);
        }
        let floor_extra = floor_tokens.saturating_mul(10);
        (standard, floor_extra)
    }

    /// Validates stateless structural invariants (called by both mempool ingress and block
    /// verification before stateful execution).
    pub fn validate_stateless(&self, expected_chain_id: u64) -> Result<(), String> {
        if self.chain_id != expected_chain_id {
            return Err(format!(
                "wrong chain_id: expected {expected_chain_id}, got {}",
                self.chain_id
            ));
        }
        let mode = AaAuthMode::from_u8(self.auth_mode)
            .ok_or_else(|| format!("unsupported auth_mode 0x{:02x}", self.auth_mode))?;
        if self.access_mode != 0 {
            return Err(format!("unsupported access_mode {}", self.access_mode));
        }
        if self.max_priority_fee_per_gas > self.max_fee_per_gas {
            return Err("max_priority_fee_per_gas exceeds max_fee_per_gas".into());
        }
        if self.signers.is_empty() || self.signers.len() > MAX_AA_SIGNERS {
            return Err(format!("invalid signer count {}", self.signers.len()));
        }
        for w in &self.signers {
            if w.signature.is_empty() || w.signature.len() > MAX_SIGNATURE_LEN {
                return Err(format!(
                    "witness signature length {} out of bounds (1..={MAX_SIGNATURE_LEN})",
                    w.signature.len()
                ));
            }
        }
        // Strictly ascending `key_slot` prevents duplicate-slot replay AND witness reordering!
        for pair in self.signers.windows(2) {
            if pair[0].key_slot >= pair[1].key_slot {
                return Err("signers must be strictly sorted ascending by key_slot".into());
            }
        }
        match mode {
            AaAuthMode::ImplicitSecp256k1 => {
                if !self.bootstrap_spec.is_empty() {
                    return Err("bootstrap_spec must be empty for ImplicitSecp256k1".into());
                }
                if self.nonce_key != 0 {
                    return Err("nonce_key must be 0 for ImplicitSecp256k1".into());
                }
                if self.signers.len() != 1 || self.signers[0].key_slot != 0 {
                    return Err("ImplicitSecp256k1 requires exactly one witness at slot 0".into());
                }
            }
            AaAuthMode::Registered => {
                if !self.bootstrap_spec.is_empty() {
                    return Err("bootstrap_spec must be empty for Registered mode".into());
                }
                if self.signers.iter().any(|w| w.key_slot == 0) {
                    return Err("Registered mode cannot reference virtual slot 0".into());
                }
                if self.nonce_key != 0 {
                    if self.signers.len() != 1 || self.signers[0].key_slot != self.nonce_key {
                        return Err(
                            "FunctionCall tx requires single witness matching nonce_key".into()
                        );
                    }
                    if !self.value.is_zero() {
                        return Err("FunctionCall tx must have value == 0".into());
                    }
                    let TxKind::Call(target) = self.to else {
                        return Err("FunctionCall tx cannot deploy contracts".into());
                    };
                    if target == self.sender || is_forbidden_session_target(target) {
                        return Err(
                            "FunctionCall tx cannot target self, zero address, or precompiles"
                                .into(),
                        );
                    }
                    if self.data.len() < 4 {
                        return Err("FunctionCall tx requires 4-byte function selector".into());
                    }
                }
            }
            AaAuthMode::WotsC => {
                let [witness] = self.signers.as_slice() else {
                    return Err("WOTS+C requires one witness".into());
                };
                let payment =
                    wots::Witness::parse(&witness.signature).map_err(|e| e.to_string())?;
                if witness.key_slot == 0
                    || self.nonce_key != u16::from(payment.lane()) + 1
                    || self.nonce != payment.nonce()
                    || !matches!(self.to, TxKind::Call(_))
                {
                    return Err("invalid WOTS+C payment lane, nonce or destination".into());
                }
                if !self.bootstrap_spec.is_empty() {
                    let spec = BootstrapSpec::from_rlp_bytes(&self.bootstrap_spec)?;
                    if self.nonce != 0
                        || witness.key_slot != 1
                        || spec.salt != B256::ZERO
                        || spec.threshold != 1
                        || spec.keys.len() != 1
                        || spec.keys[0].weight != 1
                        || spec.keys[0].key_type != KeyType::WotsC as u8
                        || spec.compute_address() != self.sender
                    {
                        return Err("invalid WOTS+C opening".into());
                    }
                }
            }
            AaAuthMode::BootstrapPq => {
                if self.bootstrap_spec.is_empty() {
                    return Err("BootstrapPq requires non-empty bootstrap_spec".into());
                }
                if self.nonce_key != 0 || self.nonce != 0 {
                    return Err("BootstrapPq requires nonce_key == 0 and nonce == 0".into());
                }
                let spec = BootstrapSpec::from_rlp_bytes(&self.bootstrap_spec)?;
                if spec.compute_address() != self.sender {
                    return Err("sender does not match counterfactual BootstrapSpec address".into());
                }
                if spec.keys.is_empty() || spec.keys.len() > MAX_BOOTSTRAP_KEYS {
                    return Err("invalid BootstrapSpec key count".into());
                }
                if spec.threshold == 0 {
                    return Err("BootstrapSpec threshold must be >= 1".into());
                }
            }
        }
        Ok(())
    }
}

fn invalid(reason: impl ToString) -> HandlerError {
    AaError::Invalid(reason.to_string()).into_handler_err()
}

/// A stateful witness is consumed once, before the reversible call frame.
fn verify_registered(
    evm: &mut Evm<'_, CwEvmTypes>,
    tx: &TxAaNative,
    witness: &AaSignerWitness,
    kind: KeyType,
    digest: B256,
    advances: &mut Vec<(B256, wots::Advance)>,
) -> HandlerResult<u64> {
    let id = read_key_id(evm, tx.sender, witness.key_slot)?;
    if kind == KeyType::WotsC {
        let update = wots::verify_live(evm, tx.sender, id, digest, witness)?.map_err(invalid)?;
        advances.push((id, update));
        return Ok(kind.verify_gas() + wots::ADVANCE_GAS);
    }
    if tx.is_wots_payment() {
        return Err(invalid("payment lane requires a WOTS+C key"));
    }

    let blob =
        load_key_blob(evm, id)?.ok_or_else(|| AaError::KeyBlobNotFound(id).into_handler_err())?;
    let (stored, public) = decode_key_blob(&blob).map_err(invalid)?;
    if stored != kind {
        return Err(invalid("key blob type mismatch"));
    }
    probe::verify(
        evm.ext_mut().probe.as_mut(),
        digest,
        witness,
        || probe::Key::Blob(blob.clone()),
        || verify_signature(kind, public, digest, &witness.signature).map(|()| None),
    )
    .map_err(invalid)?;
    Ok(KEY_BLOB_LOAD_GAS + kind.verify_gas())
}

/// Both the first transaction and a first-use reset activate a frozen account.
pub(super) fn activate(
    evm: &mut Evm<'_, CwEvmTypes>,
    caller: Address,
    threshold: u16,
    total: u16,
    staged_keys: &[(KeyType, B256, u16)],
) -> evm2::evm::DbResult<()> {
    let next_slot = u16::try_from(staged_keys.len() + 1).expect("bounded bootstrap key count");
    write_account_meta(
        evm,
        caller,
        AccountMeta {
            aa_enabled: true,
            frozen: true,
            threshold,
            active_full_count: staged_keys.len() as u16,
            active_full_weight: total,
            total_pq_weight: total,
            next_slot,
            // Bootstrap keys are non-expiring (`valid_after = 0, valid_until = 0`).
            permanent_pq_weight: total,
        },
    )?;
    for (idx, (kt, key_id, weight)) in staged_keys.iter().copied().enumerate() {
        let slot = (idx + 1) as u16;
        write_key_meta(
            evm,
            caller,
            slot,
            KeySlotMeta {
                active: true,
                role: TxAuthRole::FullAccess,
                key_type: kt,
                weight,
                valid_after: 0,
                valid_until: 0,
                selector_count: 0,
            },
        )?;
        write_key_id(evm, caller, slot, key_id)?;
        write_active_key_id(evm, caller, key_id, true)?;
    }

    Ok(())
}

/// Prepared state passed between `prepare_aa_native` and `execute_aa_native`.
pub struct PreparedAaTx {
    caller: Address,
    gas_price: U256,
    intrinsic: u64,
    initial_state_gas: u64,
    floor_gas: u64,
    sender_nonce: u64,
    auth_ctx: TxAuthContext,
    escrow_slot: Option<(u16, U256)>,
}

/// Validates a `0x7a` [`TxAaNative`] transaction, checks nonce and balance BEFORE verifying
/// cryptographic witnesses, authenticates signers against live `0x201` storage + `CodeQmdb`
/// (or counterfactual `BootstrapSpec`), bumps the 1D/2D nonce, and charges upfront gas.
pub fn prepare_aa_native(
    req: &mut TxRequest<'_, '_, CwEvmTypes, TxAaNative>,
) -> HandlerResult<PreparedAaTx> {
    // Always clear any leftover transient key-blob map from a prior failed handler first!
    req.host.ext_mut().staged_key_blobs.clear();

    let tx = req.tx.inner();
    let caller = tx.sender;
    if req.tx.signer() != caller {
        return Err(
            AaError::Invalid("recovered signer does not match tx.sender".into()).into_handler_err(),
        );
    }
    let chain_id = req.host.version().chain_id;
    tx.validate_stateless(chain_id)
        .map_err(|e| AaError::Invalid(e).into_handler_err())?;

    let max_fee_per_gas = U256::from(tx.max_fee_per_gas);
    let max_priority_fee_per_gas = U256::from(tx.max_priority_fee_per_gas);
    let gas_price = effective_gas_price(
        max_fee_per_gas,
        max_priority_fee_per_gas,
        req.host.block().basefee,
    );

    validate_priority_fee(
        req.host.version(),
        max_fee_per_gas,
        max_priority_fee_per_gas,
    )?;
    validate_gas_price(req.host.version(), gas_price, req.host.block().basefee)?;
    validate_chain_id(req.host.version(), Some(tx.chain_id), false)?;
    validate_tx_gas_limit_cap(req.host.version(), tx.gas_limit)?;
    validate_block_gas_limit(req.host.version(), tx.gas_limit, req.host.block().gas_limit)?;
    validate_create_initcode(req.host.version(), tx.to, &tx.data)?;
    validate_nonce_not_overflow(tx.nonce)?;

    let (access_list_accounts, access_list_storage_keys) = access_list_counts(&tx.access_list);
    let (mut intrinsic, mut floor_gas) = intrinsic_and_floor_gas(
        req.host.version(),
        caller,
        tx.to,
        &tx.data,
        access_list_accounts,
        access_list_storage_keys,
        tx.value,
    );
    let (witness_gas, witness_floor) = tx.witness_data_gas();
    intrinsic = intrinsic.saturating_add(witness_gas);
    floor_gas = floor_gas.saturating_add(witness_floor);

    // Reject underpriced payloads before reading keys or checking signatures.
    validate_intrinsic_gas(tx.gas_limit, intrinsic, 0)?;
    validate_floor_gas(tx.gas_limit, floor_gas)?;

    // A first payment may arrive after another lane has already opened the account.
    let meta = read_account_meta(req.host, caller)?;
    let mode =
        match AaAuthMode::from_u8(tx.auth_mode).ok_or_else(|| invalid("invalid auth_mode"))? {
            AaAuthMode::WotsC if !meta.aa_enabled => AaAuthMode::BootstrapPq,
            mode => mode,
        };
    let (sender_nonce, balance) = {
        let sender = req.host.state_mut().account(&caller)?;
        (sender.nonce(), sender.balance())
    };
    let max_gas_cost = U256::from(tx.gas_limit).saturating_mul(max_fee_per_gas);
    let required = max_gas_cost
        .checked_add(tx.value)
        .ok_or_else(|| invalid("transaction cost overflow"))?;
    if balance < required {
        return Err(invalid("insufficient balance for gas + value"));
    }

    // WOTS+C verifies the exact live nonce together with the one-time key.
    if !tx.is_wots_payment() {
        let expected = if tx.nonce_key == 0 {
            sender_nonce
        } else {
            read_nonce_2d(req.host, caller, tx.nonce_key)?
        };
        if expected != tx.nonce {
            return Err(HandlerError::InvalidNonce {
                expected,
                got: tx.nonce,
            });
        }
    }
    let digest = tx.signing_digest();
    let timestamp = req.host.block().timestamp.to::<u64>();
    let mut advances = Vec::new();

    // Authenticate according to mode and accumulate per-signer verification + key-blob gas.
    let mut aa_extra_gas = 0u64;
    let mut escrow_slot: Option<(u16, U256)> = None;
    let auth_ctx: TxAuthContext;

    match mode {
        AaAuthMode::ImplicitSecp256k1 => {
            if meta.frozen || meta.threshold > 1 {
                return Err(AaError::ClassicalFrozen.into_handler_err());
            }
            aa_extra_gas = aa_extra_gas.saturating_add(KeyType::Secp256k1.verify_gas());
            let witness = &tx.signers[0];
            probe::verify(
                req.host.ext_mut().probe.as_mut(),
                digest,
                witness,
                || probe::Key::Implicit(caller),
                || {
                    verify_signature(
                        KeyType::Secp256k1,
                        caller.as_slice(),
                        digest,
                        &witness.signature,
                    )
                    .map(|()| None)
                },
            )
            .map_err(invalid)?;
            auth_ctx = TxAuthContext {
                role: TxAuthRole::FullAccess,
                key_slot: 0,
                is_pq: false,
                pq_verified_weight: 0,
            };
        }
        AaAuthMode::Registered | AaAuthMode::WotsC => {
            if !meta.aa_enabled {
                return Err(AaError::Invalid("AA not enabled on account".into()).into_handler_err());
            }

            if tx.nonce_key == 0 || tx.is_wots_payment() {
                // Check full-access permissions before consuming any payment keys.
                let mut total_weight: u16 = 0;
                let mut pq_weight: u16 = 0;
                let mut all_pq = true;
                for witness in &tx.signers {
                    let kmeta =
                        read_key_meta(req.host, caller, witness.key_slot)?.ok_or_else(|| {
                            AaError::Invalid(format!("unknown key slot {}", witness.key_slot))
                                .into_handler_err()
                        })?;
                    if !kmeta.is_valid_at(timestamp) {
                        return Err(AaError::Invalid(format!(
                            "key slot {} is inactive or expired",
                            witness.key_slot
                        ))
                        .into_handler_err());
                    }
                    if kmeta.role != TxAuthRole::FullAccess {
                        return Err(AaError::Invalid(
                            "FunctionCall key cannot sign nonce_key == 0 tx".into(),
                        )
                        .into_handler_err());
                    }
                    if meta.frozen && !kmeta.key_type.is_post_quantum() {
                        return Err(AaError::ClassicalFrozen.into_handler_err());
                    }
                    aa_extra_gas += verify_registered(
                        req.host,
                        tx,
                        witness,
                        kmeta.key_type,
                        digest,
                        &mut advances,
                    )?;
                    total_weight = total_weight.checked_add(kmeta.weight).ok_or_else(|| {
                        AaError::Invalid("multisig weight overflow".into()).into_handler_err()
                    })?;
                    if kmeta.key_type.is_post_quantum() {
                        pq_weight = pq_weight.checked_add(kmeta.weight).ok_or_else(|| {
                            AaError::Invalid("PQ weight overflow".into()).into_handler_err()
                        })?;
                    } else {
                        all_pq = false;
                    }
                }
                let required = meta.threshold.max(1);
                if total_weight < required {
                    return Err(AaError::Invalid(format!(
                        "insufficient multisig weight: got {total_weight}, need {required}"
                    ))
                    .into_handler_err());
                }
                let primary_slot = if tx.signers.len() == 1 {
                    tx.signers[0].key_slot
                } else {
                    0
                };
                auth_ctx = TxAuthContext {
                    role: TxAuthRole::FullAccess,
                    key_slot: primary_slot,
                    is_pq: all_pq && pq_weight >= required,
                    pq_verified_weight: pq_weight,
                };
            } else {
                // Scoped FunctionCall session key (`nonce_key == key_slot >= 1`).
                let slot = tx.nonce_key;
                let witness = &tx.signers[0];
                let kmeta = read_key_meta(req.host, caller, slot)?.ok_or_else(|| {
                    AaError::Invalid(format!("unknown FunctionCall slot {slot}")).into_handler_err()
                })?;
                if !kmeta.is_valid_at(timestamp) {
                    return Err(
                        AaError::Invalid("FunctionCall key inactive or expired".into())
                            .into_handler_err(),
                    );
                }
                if kmeta.role != TxAuthRole::FunctionCall {
                    return Err(AaError::Invalid("slot is not a FunctionCall key".into())
                        .into_handler_err());
                }
                if meta.frozen && !kmeta.key_type.is_post_quantum() {
                    return Err(AaError::ClassicalFrozen.into_handler_err());
                }
                let TxKind::Call(target) = tx.to else {
                    return Err(
                        AaError::Invalid("FunctionCall cannot create contracts".into())
                            .into_handler_err(),
                    );
                };
                let allowed_target = read_key_target(req.host, caller, slot)?;
                if target != allowed_target
                    || target == caller
                    || is_forbidden_session_target(target)
                {
                    return Err(
                        AaError::Invalid("FunctionCall target mismatch".into()).into_handler_err()
                    );
                }
                let sel_word = read_key_selectors(req.host, caller, slot)?;
                let mut sel = [0u8; 4];
                sel.copy_from_slice(&tx.data[..4]);
                if !selector_allowed(sel_word, kmeta.selector_count, sel) {
                    return Err(
                        AaError::Invalid("FunctionCall selector not permitted".into())
                            .into_handler_err(),
                    );
                }
                let allowance = read_key_escrow(req.host, caller, slot)?;
                if allowance < max_gas_cost {
                    return Err(
                        AaError::Invalid("insufficient FunctionCall gas allowance".into())
                            .into_handler_err(),
                    );
                }

                aa_extra_gas += verify_registered(
                    req.host,
                    tx,
                    witness,
                    kmeta.key_type,
                    digest,
                    &mut advances,
                )?;
                escrow_slot = Some((slot, allowance));
                auth_ctx = TxAuthContext {
                    role: TxAuthRole::FunctionCall,
                    key_slot: slot,
                    is_pq: kmeta.key_type.is_post_quantum(),
                    pq_verified_weight: 0,
                };
            }
        }
        AaAuthMode::BootstrapPq => {
            // Counterfactual PQ-from-Block-0 activation!
            let spec = BootstrapSpec::from_rlp_bytes(&tx.bootstrap_spec)
                .map_err(|e| AaError::Invalid(e).into_handler_err())?;
            if meta.aa_enabled {
                return Err(
                    AaError::Invalid("PQ account already activated".into()).into_handler_err()
                );
            }
            {
                let acc = req.host.state_mut().account(&caller)?;
                if acc.nonce() != 0 {
                    return Err(
                        AaError::Invalid("BootstrapPq requires account nonce == 0".into())
                            .into_handler_err(),
                    );
                }
                let code_hash = acc.code_hash();
                if code_hash != KECCAK256_EMPTY && code_hash != B256::ZERO {
                    return Err(AaError::Invalid(
                        "BootstrapPq cannot activate an address with existing bytecode".into(),
                    )
                    .into_handler_err());
                }
            }

            // Install the verified opening and charge for every persistent word.
            let verified = spec
                .verify(digest, &tx.signers, req.host.ext_mut().probe.as_mut())
                .map_err(invalid)?;
            aa_extra_gas += verified.gas + 20_000;
            let mut staged_keys = Vec::with_capacity(verified.keys.len());
            for (i, key) in verified.keys.into_iter().enumerate() {
                let blob_len = key.blob.len() as u64;
                let (key_id, is_new) = stage_key_blob(req.host, key.blob)?;
                if is_new {
                    aa_extra_gas += blob_len * KEY_BLOB_DEPOSIT_GAS_PER_BYTE;
                }
                if key.kind == KeyType::WotsC {
                    let opening = wots::Opening::parse(&spec.keys[i].pubkey).map_err(invalid)?;
                    if !wots::enroll(req.host, caller, key_id, opening, key.first)? {
                        return Err(invalid("retired WOTS+C key"));
                    }
                    aa_extra_gas += wots::INSTALL_GAS;
                }
                aa_extra_gas += 60_000;
                staged_keys.push((key.kind, key_id, key.weight));
            }

            activate(
                req.host,
                caller,
                spec.threshold,
                verified.total,
                &staged_keys,
            )?;

            auth_ctx = TxAuthContext {
                role: TxAuthRole::FullAccess,
                key_slot: if tx.signers.len() == 1 {
                    tx.signers[0].key_slot
                } else {
                    0
                },
                is_pq: true,
                pq_verified_weight: verified.signed,
            };
        }
    }

    intrinsic = intrinsic.saturating_add(aa_extra_gas);
    let initial_state_gas = 0;
    validate_intrinsic_gas(tx.gas_limit, intrinsic, initial_state_gas)?;
    validate_execution_gas_limit_cap(req.host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    // Once accepted, a revert must still retire every signing position.
    for (id, advance) in advances {
        advance.commit(req.host, caller, id)?;
    }
    if tx.nonce_key == 0 || mode == AaAuthMode::BootstrapPq {
        req.host
            .state_mut()
            .account(&caller)?
            .set_nonce(sender_nonce + 1);
    } else if !tx.is_wots_payment() {
        write_nonce_2d(req.host, caller, tx.nonce_key, tx.nonce + 1)?;
    }
    req.host.state_mut().prewarm(&caller);
    warm_base_accounts(req.host, tx.to);
    warm_access_list(req.host, &tx.access_list);

    let effective_gas_cost = U256::from(tx.gas_limit).saturating_mul(gas_price);
    CwHooks::before_execution(req.host, req.envelope, caller, effective_gas_cost)?;

    Ok(PreparedAaTx {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
        auth_ctx,
        escrow_slot,
    })
}

/// Executes and settles a prepared `0x7a` [`TxAaNative`] transaction.
pub fn execute_aa_native(
    req: TxRequest<'_, '_, CwEvmTypes, TxAaNative>,
    prepared: PreparedAaTx,
) -> HandlerResult<TxResult<CwEvmTypes>> {
    let PreparedAaTx {
        caller,
        gas_price,
        intrinsic,
        initial_state_gas,
        floor_gas,
        sender_nonce,
        auth_ctx,
        escrow_slot,
    } = prepared;
    let tx = req.tx.inner();

    let (execution_gas_limit, reservoir) = initial_gas_and_reservoir(
        req.host.version(),
        tx.gas_limit,
        intrinsic,
        initial_state_gas,
    );
    *req.host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(req.host.version().chain_id),
        ext: auth_ctx,
        ..TxEnvExt::default()
    };

    let mut tx_gas =
        GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let frame = prepare_initial_frame(
        req.host,
        caller,
        sender_nonce,
        tx.to,
        &tx.data,
        tx.value,
        &mut tx_gas,
    )?;
    let msg_result =
        execute_initial_frame(req.host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;

    let settled = CwHooks::settle_transaction(
        req.host,
        req.envelope,
        GasSettlement {
            caller,
            gas_price,
            gas_limit: tx.gas_limit,
            floor_gas,
            initial_state_gas,
            result: msg_result,
        },
    )?;

    // Deduct actual gas cost from the FunctionCall key's storage-only gas allowance (`0x201`
    // balance remains strictly 0 at all times).
    if let Some((slot, prev_allowance)) = escrow_slot {
        let actual_cost = U256::from(settled.tx_gas_used()).saturating_mul(gas_price);
        let remaining = prev_allowance.saturating_sub(actual_cost);
        write_key_escrow(req.host, caller, slot, remaining)?;
    }

    Ok(settled)
}

/// Returns `true` if `addr` is a precompile or `IAccountManager (0x201)` that `FunctionCall`
/// session keys are strictly forbidden from targeting.
pub fn is_forbidden_session_target(addr: Address) -> bool {
    if addr == ACCOUNT_MANAGER_ADDRESS || addr == Address::ZERO {
        return true;
    }
    let b = addr.as_slice();
    b[..18].iter().all(|&x| x == 0) && ((b[18] == 0 && b[19] <= 0x20) || b[18] == 0x02)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CwTxEnvelope, DEFAULT_CHAIN_ID, aa::wots::wallet::Wallet, build_evm};
    use alloy_consensus::transaction::Recovered;
    use commonware_cryptography::Secret;
    use evm2::{
        env::BlockEnv,
        evm::{AccountInfo, InMemoryDB},
    };

    #[test]
    fn repeated_preload_checks_an_opening_once() {
        // Every read expansion runs the same signed transaction against a fresh overlay.
        let wallet = Wallet::native(&Secret::new([91; 32]), DEFAULT_CHAIN_ID);
        let sender = wallet.address();
        let call = TxAaNative {
            chain_id: DEFAULT_CHAIN_ID,
            sender,
            auth_mode: AaAuthMode::WotsC as u8,
            nonce_key: 0,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(Address::repeat_byte(0x42)),
            value: U256::ONE,
            data: Bytes::new(),
            access_list: AccessList::default(),
            access_mode: 0,
            bootstrap_spec: Bytes::new(),
            signers: Vec::new(),
        };
        let tx = wallet.payment(call.clone(), 1, 0, 0, |_| true).unwrap();
        let recovered = Recovered::new_unchecked(CwTxEnvelope::AaNative(tx), sender);
        let build = || {
            let mut db = InMemoryDB::default();
            db.insert_account_info(&sender, AccountInfo::default().with_balance(U256::MAX));
            let block = BlockEnv::<CwEvmTypes> {
                gas_limit: U256::from(1_000_000),
                ..Default::default()
            };
            build_evm(DEFAULT_CHAIN_ID, block, db, [])
        };

        // The call still executes in each overlay.
        wots::OPENING_CHECKS.set(0);
        let mut probes = ProbeSignatures::default();
        for _ in 0..3 {
            let mut evm = build();
            assert!(
                probes
                    .transact(&mut evm, &recovered)
                    .unwrap()
                    .result
                    .is_success()
            );
        }
        assert_eq!(wots::OPENING_CHECKS.get(), 1);

        // A changed witness leaves the signing digest unchanged. It must be checked.
        let mut altered = recovered.inner().as_aa_native().unwrap().clone();
        let mut bytes = altered.signers[0].signature.to_vec();
        bytes[9] ^= 1;
        altered.signers[0].signature = bytes.into();
        let forged = Recovered::new_unchecked(CwTxEnvelope::AaNative(altered), sender);
        assert!(probes.transact(&mut build(), &forged).is_err());
        assert_eq!(wots::OPENING_CHECKS.get(), 2);

        // Canonical execution makes its own decision after discovery.
        let mut evm = build();
        assert!(evm.transact(&recovered).unwrap().commit().is_success());
        assert_eq!(wots::OPENING_CHECKS.get(), 3);

        // After the live lane advances, even identical bytes must fail.
        let next = wallet.payment(call, 1, 0, 1, |_| true).unwrap();
        let next = Recovered::new_unchecked(CwTxEnvelope::AaNative(next), sender);
        assert!(
            probes
                .transact(&mut evm, &next)
                .unwrap()
                .result
                .is_success()
        );
        assert!(evm.transact(&next).unwrap().commit().is_success());
        assert!(probes.transact(&mut evm, &next).is_err());
    }

    #[test]
    fn tx_aa_native_2718_roundtrip_and_non_malleability() {
        let mut tx = TxAaNative {
            chain_id: 13_370,
            sender: Address::repeat_byte(0x11),
            auth_mode: AaAuthMode::Registered as u8,
            nonce_key: 0,
            nonce: 5,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 200_000,
            to: TxKind::Call(Address::repeat_byte(0x22)),
            value: U256::from(42u64),
            data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            access_list: AccessList::default(),
            access_mode: 0,
            bootstrap_spec: Bytes::new(),
            signers: vec![AaSignerWitness {
                key_slot: 1,
                signature: Bytes::from_static(&[0xaa; 64]),
            }],
        };

        let raw = tx.encode_2718();
        assert_eq!(raw[0], TX_AA_NATIVE_TYPE);
        let decoded = TxAaNative::decode_2718(&raw).unwrap();
        assert_eq!(decoded, tx);

        // Mutating signer slots or auth_mode MUST change the signing digest!
        let d0 = tx.signing_digest();
        tx.signers[0].key_slot = 2;
        assert_ne!(tx.signing_digest(), d0);

        // Non-zero access_mode MUST fail stateless validation!
        tx.access_mode = 1;
        assert!(tx.validate_stateless(13_370).is_err());
        tx.access_mode = 0;

        // Unsorted / duplicate signer slots MUST fail stateless validation!
        tx.signers.push(AaSignerWitness {
            key_slot: 2,
            signature: Bytes::from_static(&[0xbb; 64]),
        });
        assert!(tx.validate_stateless(13_370).is_err());
    }
}

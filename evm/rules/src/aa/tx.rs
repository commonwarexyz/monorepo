//! Unified `0x7a` (`TxAaNative`) transaction envelope, non-malleable signing digest,
//! counterfactual PQ-from-Block-0 [`BootstrapSpec`], and `evm2` execution handler.

use crate::{
    ACCOUNT_MANAGER_ADDRESS, CwEvmTypes, CwTxEnvelope, TxAuthContext, TxAuthRole,
    aa::{
        crypto::{
            DOMAIN_AA_TX, DOMAIN_PQ_ADDR, KEY_BLOB_DEPOSIT_GAS_PER_BYTE, KEY_BLOB_LOAD_GAS,
            KeyType, MAX_PUBKEY_LEN, MAX_SIGNATURE_LEN, decode_key_blob, encode_key_blob,
            key_blob_id,
        },
        storage::{
            AccountMeta, KeySlotMeta, account_meta_at, account_meta_input, install_key, key_id_at,
            key_id_input, key_meta_at, key_meta_input, load_key_blob, read_key_escrow,
            read_key_selectors, read_key_target, read_nonce_2d, selector_allowed, stage_key_blob,
            write_account_meta, write_key_escrow, write_nonce_2d,
        },
        verification::{Check, RelayKey, WitnessSource},
        wots,
    },
    evm::{CwHooks, TX_GAS_CAP},
    signing_key,
    staking::voting,
    tx::TX_AA_NATIVE_TYPE,
};
use alloy_eips::{eip2718::Typed2718, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, TxKind, U256, keccak256};
use alloy_rlp::{Decodable, Encodable as _, Header, RlpDecodable, RlpEncodable};
use commonware_cryptography_keccak::keccak256_many;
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
    version::GasId,
};
use std::{collections::BTreeSet, ops::Deref};

/// Maximum number of co-signers permitted in a single `0x7a` multisig transaction.
pub const MAX_AA_SIGNERS: usize = 16;

/// Maximum number of initial keys permitted in a counterfactual [`BootstrapSpec`].
pub const MAX_BOOTSTRAP_KEYS: usize = 16;

/// Strongly-typed AA transaction execution errors (downcastable from [`HandlerError::External`]).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AaError {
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
    /// One or more registered owners, or one session key.
    Registered = 0x00,
    /// Open the account and execute its first call.
    BootstrapPq = 0x01,
    /// A validator registers next epoch's keys or signals an upgrade at 0x0200.
    VoteKeys = 0x02,
}

impl AaAuthMode {
    /// Parses a `u8` mode byte.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Registered),
            0x01 => Some(Self::BootstrapPq),
            0x02 => Some(Self::VoteKeys),
            _ => None,
        }
    }
}

/// One co-signer witness attached to [`TxAaNative`].
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct AaSignerWitness {
    /// One-based slot in the opening or the registered key set.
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

struct InitialKey {
    kind: KeyType,
    blob: Bytes,
    weight: u16,
    first: Option<wots::Advance>,
}

struct PreparedBootstrap {
    keys: Vec<InitialKey>,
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

    fn prepare(
        &self,
        digest: B256,
        signers: &[AaSignerWitness],
        source: &mut WitnessSource,
    ) -> Result<PreparedBootstrap, String> {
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
            validated_keys.push(InitialKey {
                kind: kt,
                blob,
                weight: k.weight,
                first: None,
            });
        }

        let mut signed_weight: u16 = 0;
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
            key.first = wots::verify_initial(
                key.kind,
                &self.keys[idx].pubkey,
                digest,
                &witness.signature,
                source,
            )
            .map_err(|e| e.to_string())?;
            signed_weight = signed_weight
                .checked_add(key.weight)
                .ok_or_else(|| "bootstrap signed weight overflow".to_string())?;
        }
        if signed_weight < self.threshold {
            return Err("BootstrapPq witnesses do not meet threshold".into());
        }

        Ok(PreparedBootstrap {
            keys: validated_keys,
            total: total_weight,
            signed: signed_weight,
            gas: verify_gas,
        })
    }
}

/// Unified EIP-2718 `0x7a` Native Account Abstraction & Post-Quantum transaction.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable)]
pub struct TxAaNative {
    /// EIP-155 chain ID.
    pub chain_id: u64,
    /// Account address or the validator identifier returned by [voting::sender].
    pub sender: Address,
    /// Authorization mode encoded as an [`AaAuthMode`] byte.
    pub auth_mode: u8,
    /// Zero for the account nonce or the slot number for a session.
    pub nonce_key: u16,
    /// Account or session nonce, or the target epoch for a voting registration.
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
    /// RLP-encoded initial keys for bootstrap.
    pub bootstrap_spec: Bytes,
    /// Co-signer witnesses sorted strictly ascending by `key_slot`.
    pub signers: Vec<AaSignerWitness>,
}

/// An immutable transaction and the hashes that depend only on its bytes.
/// Decoders can compute these before the preceding calls have finished.
/// Key IDs, permissions and spending heads still come from live storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AaEnvelope {
    tx: TxAaNative,
    digest: B256,
    account: U256,
    slots: Vec<KeySlots>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeySlots {
    meta: U256,
    id: U256,
}

impl From<TxAaNative> for AaEnvelope {
    fn from(tx: TxAaNative) -> Self {
        // The payload digests and the storage slots are all independent.
        // Stateless validation rejects excess signers before slot lookup.
        //
        //   data | access list | spec | account | meta 0 | id 0 | meta 1 | id 1 | ...
        let list = alloy_rlp::encode(&tx.access_list);
        let mut keys = Vec::with_capacity(1 + 2 * tx.signers.len().min(MAX_AA_SIGNERS));
        keys.push(account_meta_input(tx.sender));
        for witness in tx.signers.iter().take(MAX_AA_SIGNERS) {
            keys.push(key_meta_input(tx.sender, witness.key_slot));
            keys.push(key_id_input(tx.sender, witness.key_slot));
        }
        let mut inputs = Vec::with_capacity(3 + keys.len());
        inputs.extend([
            tx.data.as_ref(),
            list.as_slice(),
            tx.bootstrap_spec.as_ref(),
        ]);
        inputs.extend(keys.iter().map(Vec::as_slice));
        let mut hashes = vec![[0u8; 32]; inputs.len()];
        keccak256_many(&inputs, &mut hashes);
        let digest = tx.digest_with_fields(&hashes[0], &hashes[1], &hashes[2]);
        let (pairs, _) = hashes[4..].as_chunks::<2>();
        let slots = pairs
            .iter()
            .map(|&[meta, id]| KeySlots {
                meta: U256::from_be_bytes(meta),
                id: U256::from_be_bytes(id),
            })
            .collect();
        Self {
            tx,
            digest,
            account: U256::from_be_bytes(hashes[3]),
            slots,
        }
    }
}

impl AaEnvelope {
    /// Storage slots for the account and each signer's metadata and key ID,
    /// in witness order. Authorization reads their values from live state.
    pub fn authorization_slots(&self) -> (U256, impl Iterator<Item = (U256, U256)> + '_) {
        (
            self.account,
            self.slots.iter().map(|key| (key.meta, key.id)),
        )
    }

    // The relay knows the signed bytes and the claimed public keys. Only
    // the validator can establish that the account authorizes these keys.
    pub(super) fn relay_checks(&self, keys: &[RelayKey]) -> Result<Vec<Check>, String> {
        let mut source = WitnessSource::Collect(Vec::with_capacity(self.signers.len()));
        match AaAuthMode::from_u8(self.auth_mode) {
            Some(AaAuthMode::BootstrapPq) if keys.is_empty() => {
                BootstrapSpec::from_rlp_bytes(&self.bootstrap_spec)?.prepare(
                    self.digest,
                    &self.signers,
                    &mut source,
                )?;
            }
            Some(AaAuthMode::Registered) if keys.len() == self.signers.len() => {
                for (key, witness) in keys.iter().zip(&self.signers) {
                    if key.public.len() > MAX_PUBKEY_LEN {
                        return Err("oversized relay public key".into());
                    }
                    if key.kind == KeyType::WotsC {
                        let payment = wots::Witness::parse(&witness.signature)
                            .and_then(|proof| proof.relay_payment(self.digest, &key.public))
                            .map_err(|e| e.to_string())?;
                        source.check(payment.into()).map_err(|e| e.to_string())?;
                    } else {
                        source
                            .stateless(
                                key.kind,
                                key.public.clone(),
                                self.digest,
                                &witness.signature,
                            )
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            Some(AaAuthMode::VoteKeys) | None => return Err("expected a wallet transaction".into()),
            _ => return Err("wrong number of relay public keys".into()),
        }
        Ok(source.take_checks())
    }

    pub(crate) const fn transaction(&self) -> &TxAaNative {
        &self.tx
    }
}

impl Deref for AaEnvelope {
    type Target = TxAaNative;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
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

    /// Binds the execution fields, authorization mode, opening and ordered
    /// signer slots. Each witness signs the same digest.
    pub fn signing_digest(&self) -> B256 {
        let mut al_rlp = Vec::new();
        self.access_list.encode(&mut al_rlp);
        self.digest_with_fields(
            &keccak256(&self.data).0,
            &keccak256(&al_rlp).0,
            &keccak256(&self.bootstrap_spec).0,
        )
    }

    fn digest_with_fields(&self, data: &[u8; 32], list: &[u8; 32], spec: &[u8; 32]) -> B256 {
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
        buf.extend_from_slice(data);
        buf.extend_from_slice(list);
        buf.push(self.access_mode);
        buf.extend_from_slice(spec);
        buf.extend_from_slice(&(self.signers.len() as u16).to_be_bytes());
        for w in &self.signers {
            buf.extend_from_slice(&w.key_slot.to_be_bytes());
        }
        keccak256(&buf)
    }

    // Price key and witness bytes as calldata in the ordinary intrinsic cost.
    // CwHooks applies the transaction floor once across all variable fields.
    fn witness_data_gas(&self, version: &evm2::version::Version) -> u64 {
        let gas = &version.gas_params;
        let tokens = |data: &[u8]| gas.tx_calldata_tokens(data).0;
        let mut total = tokens(&self.bootstrap_spec);
        for signer in &self.signers {
            total += tokens(&signer.signature);
        }
        total * gas.get(GasId::TxTokenCost)
    }

    // The signer list is part of the signed message. Check it before
    // reserving a one-time key, while signatures can still be empty.
    pub(super) fn validate_signer_slots(&self) -> Result<(), &'static str> {
        if !(1..=MAX_AA_SIGNERS).contains(&self.signers.len()) {
            return Err("invalid signer count");
        }
        let mut previous = 0;
        for witness in &self.signers {
            if witness.key_slot <= previous {
                return Err("signer slots must be nonzero and strictly increasing");
            }
            previous = witness.key_slot;
        }
        Ok(())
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
        if mode == AaAuthMode::VoteKeys {
            return voting::validate(self);
        }
        self.validate_signer_slots()?;
        for w in &self.signers {
            if w.signature.is_empty() || w.signature.len() > MAX_SIGNATURE_LEN {
                return Err(format!(
                    "witness signature length {} out of bounds (1..={MAX_SIGNATURE_LEN})",
                    w.signature.len()
                ));
            }
        }
        match mode {
            AaAuthMode::VoteKeys => unreachable!("handled before account witnesses"),
            AaAuthMode::Registered => {
                if !self.bootstrap_spec.is_empty() {
                    return Err("bootstrap_spec must be empty for Registered mode".into());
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
    tx: &AaEnvelope,
    index: usize,
    kind: KeyType,
    advances: &mut Vec<(U256, wots::Advance)>,
    source: &mut WitnessSource,
) -> HandlerResult<u64> {
    let witness = &tx.signers[index];
    let digest = tx.digest;
    if kind == KeyType::WotsC {
        // Rotation can change the directory entry without consuming a session nonce.
        let word = signing_key(evm, &ACCOUNT_MANAGER_ADDRESS, tx.slots[index].id)?.current();
        let id = B256::from(word.to_be_bytes::<32>());
        evm.ext_mut().hint_signing_key(id);
        let update =
            wots::verify_live(evm, tx.sender, id, digest, witness, source)?.map_err(invalid)?;
        advances.push(update);
        return Ok(kind.verify_gas() + wots::ADVANCE_GAS);
    }
    let id = key_id_at(evm, tx.slots[index].id)?;
    let blob =
        load_key_blob(evm, id)?.ok_or_else(|| AaError::KeyBlobNotFound(id).into_handler_err())?;
    let (stored, public) = decode_key_blob(&blob).map_err(invalid)?;
    if stored != kind {
        return Err(invalid("key blob type mismatch"));
    }
    source
        .stateless(kind, blob.slice_ref(public), digest, &witness.signature)
        .map_err(invalid)?;
    Ok(KEY_BLOB_LOAD_GAS + kind.verify_gas())
}

/// The first transaction installs only the keys committed by the address.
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
            threshold,
            active_full_count: staged_keys.len() as u16,
            active_full_weight: total,
            unrestricted_weight: total,
            next_slot,
        },
    )?;
    for (idx, (kt, key_id, weight)) in staged_keys.iter().copied().enumerate() {
        let slot = (idx + 1) as u16;
        install_key(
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
            key_id,
        )?;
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

/// Verify the witnesses, consume their nonces and charge for the call.
pub fn prepare_aa_native(
    req: &mut TxRequest<'_, '_, CwEvmTypes, AaEnvelope>,
) -> HandlerResult<PreparedAaTx> {
    // Only transaction witnesses may be deferred. Contract signature queries
    // and enrollment proofs must return their verdict to the current call.
    let mut source = std::mem::take(&mut req.host.ext_mut().witnesses);
    let result = prepare(
        req.host,
        req.envelope,
        req.tx.inner(),
        req.tx.signer(),
        &mut source,
    );
    req.host.ext_mut().witnesses = source;
    result
}

fn prepare(
    host: &mut Evm<'_, CwEvmTypes>,
    envelope: &CwTxEnvelope,
    tx: &AaEnvelope,
    signer: Address,
    source: &mut WitnessSource,
) -> HandlerResult<PreparedAaTx> {
    // Discard key blobs that a previous failed transaction could have staged.
    host.ext_mut().staged_key_blobs.clear();
    host.ext_mut().native_state_gas = 0;
    let caller = tx.sender;
    if signer != caller {
        return Err(invalid("recovered signer does not match tx.sender"));
    }
    let chain_id = host.version().chain_id;
    tx.validate_stateless(chain_id)
        .map_err(|e| AaError::Invalid(e).into_handler_err())?;

    let max_fee_per_gas = U256::from(tx.max_fee_per_gas);
    let max_priority_fee_per_gas = U256::from(tx.max_priority_fee_per_gas);
    let gas_price = effective_gas_price(
        max_fee_per_gas,
        max_priority_fee_per_gas,
        host.block().basefee,
    );

    validate_priority_fee(host.version(), max_fee_per_gas, max_priority_fee_per_gas)?;
    let mode = AaAuthMode::from_u8(tx.auth_mode).ok_or_else(|| invalid("invalid auth_mode"))?;
    if mode != AaAuthMode::VoteKeys {
        validate_gas_price(host.version(), gas_price, host.block().basefee)?;
    }
    validate_chain_id(host.version(), Some(tx.chain_id), false)?;
    validate_tx_gas_limit_cap(host.version(), tx.gas_limit)?;
    validate_block_gas_limit(host.version(), tx.gas_limit, host.block().gas_limit)?;
    validate_create_initcode(host.version(), tx.to, &tx.data)?;
    validate_nonce_not_overflow(tx.nonce)?;

    let (access_list_accounts, access_list_storage_keys) = access_list_counts(&tx.access_list);
    let (mut intrinsic, mut floor_gas) = intrinsic_and_floor_gas(
        host.version(),
        caller,
        tx.to,
        &tx.data,
        access_list_accounts,
        access_list_storage_keys,
        tx.value,
    );

    // The destination is already warm. Waive its address charge once
    // for storage hints. The entire list still counts toward the byte floor.
    if mode != AaAuthMode::VoteKeys
        && let TxKind::Call(to) = tx.to
        && tx
            .access_list
            .iter()
            .any(|item| item.address == to && !item.storage_keys.is_empty())
    {
        intrinsic -= host
            .version()
            .gas_params
            .get(GasId::TxAccessListAddressCost);
    }
    intrinsic = intrinsic.saturating_add(tx.witness_data_gas(host.version()));
    let mut initial_state_gas = 0;
    CwHooks::adjust_intrinsic_gas(
        host,
        envelope,
        &mut intrinsic,
        &mut initial_state_gas,
        &mut floor_gas,
    )?;

    // Reject underpriced payloads before reading keys or checking signatures.
    validate_intrinsic_gas(tx.gas_limit, intrinsic, initial_state_gas)?;
    validate_floor_gas(tx.gas_limit, floor_gas)?;

    // Only the voting registry can authorize a fee-free call. Its epoch tag
    // replaces the wallet nonce. Every failed call invalidates the transaction.
    if mode == AaAuthMode::VoteKeys {
        if U256::from(tx.gas_limit) != host.block().gas_limit.min(U256::from(TX_GAS_CAP))
            || !voting::enabled(host, tx)
        {
            return Err(invalid(
                "validator call unavailable for this epoch or gas budget",
            ));
        }
        validate_execution_gas_limit_cap(host.version(), tx.gas_limit, intrinsic, floor_gas)?;
        warm_base_accounts(host, tx.to);
        warm_access_list(host, &tx.access_list);
        return Ok(PreparedAaTx {
            caller,
            gas_price: U256::ZERO,
            intrinsic,
            initial_state_gas,
            floor_gas,
            sender_nonce: 0,
            auth_ctx: TxAuthContext {
                role: TxAuthRole::VoteKeys,
                ..Default::default()
            },
            escrow_slot: None,
        });
    }

    // The account nonce orders full-access calls, including stateful signatures.
    let meta = account_meta_at(host, tx.account)?;
    let (sender_nonce, balance) = {
        let sender = host.state_mut().account(&caller)?;
        (sender.nonce(), sender.balance())
    };
    let max_gas_cost = U256::from(tx.gas_limit).saturating_mul(max_fee_per_gas);
    let required = max_gas_cost
        .checked_add(tx.value)
        .ok_or_else(|| invalid("transaction cost overflow"))?;
    if balance < required {
        return Err(invalid("insufficient balance for gas + value"));
    }

    let expected = if tx.nonce_key == 0 {
        sender_nonce
    } else {
        u64::try_from(read_nonce_2d(host, caller, tx.nonce_key)?)
            .map_err(|_| invalid("session nonce exceeds u64"))?
    };
    if expected != tx.nonce {
        return Err(HandlerError::InvalidNonce {
            expected,
            got: tx.nonce,
        });
    }
    let digest = tx.digest;
    let timestamp = host.block().timestamp.to::<u64>();
    let mut advances = Vec::new();

    // Authenticate according to mode and accumulate per-signer verification + key-blob gas.
    let mut aa_extra_gas = 0u64;
    let mut escrow_slot: Option<(u16, U256)> = None;
    let auth_ctx: TxAuthContext;

    match mode {
        AaAuthMode::VoteKeys => unreachable!("handled before account access"),
        AaAuthMode::Registered => {
            if !meta.aa_enabled {
                return Err(AaError::Invalid("AA not enabled on account".into()).into_handler_err());
            }

            if tx.nonce_key == 0 {
                // Check full-access permissions before consuming any payment keys.
                let mut total_weight: u16 = 0;
                for (index, witness) in tx.signers.iter().enumerate() {
                    let kmeta = key_meta_at(host, tx.slots[index].meta)?.ok_or_else(|| {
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
                    aa_extra_gas +=
                        verify_registered(host, tx, index, kmeta.key_type, &mut advances, source)?;
                    total_weight = total_weight.checked_add(kmeta.weight).ok_or_else(|| {
                        AaError::Invalid("multisig weight overflow".into()).into_handler_err()
                    })?;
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
                    is_pq: true,
                    pq_verified_weight: total_weight,
                };
            } else {
                // Scoped FunctionCall session key (`nonce_key == key_slot >= 1`).
                let slot = tx.nonce_key;
                let kmeta = key_meta_at(host, tx.slots[0].meta)?.ok_or_else(|| {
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
                let TxKind::Call(target) = tx.to else {
                    return Err(
                        AaError::Invalid("FunctionCall cannot create contracts".into())
                            .into_handler_err(),
                    );
                };
                let allowed_target = read_key_target(host, caller, slot)?;
                if target != allowed_target
                    || target == caller
                    || is_forbidden_session_target(target)
                {
                    return Err(
                        AaError::Invalid("FunctionCall target mismatch".into()).into_handler_err()
                    );
                }
                let sel_word = read_key_selectors(host, caller, slot)?;
                let mut sel = [0u8; 4];
                sel.copy_from_slice(&tx.data[..4]);
                if !selector_allowed(sel_word, kmeta.selector_count, sel) {
                    return Err(
                        AaError::Invalid("FunctionCall selector not permitted".into())
                            .into_handler_err(),
                    );
                }
                let allowance = read_key_escrow(host, caller, slot)?;
                if allowance < max_gas_cost {
                    return Err(
                        AaError::Invalid("insufficient FunctionCall gas allowance".into())
                            .into_handler_err(),
                    );
                }

                aa_extra_gas +=
                    verify_registered(host, tx, 0, kmeta.key_type, &mut advances, source)?;
                escrow_slot = Some((slot, allowance));
                auth_ctx = TxAuthContext {
                    role: TxAuthRole::FunctionCall,
                    key_slot: slot,
                    is_pq: true,
                    pq_verified_weight: 0,
                };
            }
        }
        AaAuthMode::BootstrapPq => {
            // Only an unused address can install its initial keys.
            let spec = BootstrapSpec::from_rlp_bytes(&tx.bootstrap_spec)
                .map_err(|e| AaError::Invalid(e).into_handler_err())?;
            if meta.aa_enabled {
                return Err(
                    AaError::Invalid("PQ account already activated".into()).into_handler_err()
                );
            }
            {
                let acc = host.state_mut().account(&caller)?;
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

            // Install the opening and charge for every persistent word.
            let prepared = spec.prepare(digest, &tx.signers, source).map_err(invalid)?;
            aa_extra_gas += prepared.gas + 20_000;
            let mut staged_keys = Vec::with_capacity(prepared.keys.len());
            for (i, key) in prepared.keys.into_iter().enumerate() {
                let blob_len = key.blob.len() as u64;
                let (key_id, is_new) = stage_key_blob(host, key.blob)?;
                if is_new {
                    aa_extra_gas += blob_len * KEY_BLOB_DEPOSIT_GAS_PER_BYTE;
                }
                if key.kind == KeyType::WotsC {
                    let opening = wots::Opening::parse(&spec.keys[i].pubkey).map_err(invalid)?;
                    // A single-key opening establishes the complete policy for its
                    // successor. Blob deposits and call effects stay out of the queue.
                    if host.ext().admitting && spec.keys.len() == 1 {
                        for slot in [
                            tx.account,
                            tx.slots[0].meta,
                            tx.slots[0].id,
                            wots::slot_label(caller, key_id),
                            wots::slot_head(caller, key_id),
                        ] {
                            signing_key(host, &ACCOUNT_MANAGER_ADDRESS, slot)?;
                        }
                        host.ext_mut().hint_signing_key(key_id);
                    }
                    if !wots::enroll(host, caller, key_id, opening, key.first)? {
                        return Err(invalid("retired WOTS+C key"));
                    }
                    aa_extra_gas += wots::INSTALL_GAS;
                }
                aa_extra_gas += 60_000;
                staged_keys.push((key.kind, key_id, key.weight));
            }

            activate(host, caller, spec.threshold, prepared.total, &staged_keys)?;

            auth_ctx = TxAuthContext {
                role: TxAuthRole::FullAccess,
                key_slot: if tx.signers.len() == 1 {
                    tx.signers[0].key_slot
                } else {
                    0
                },
                is_pq: true,
                pq_verified_weight: prepared.signed,
            };
        }
    }

    // Authorization writes survive a call revert. A failed gas check discards
    // the whole transaction, including the first session nonce and any keys.
    for (slot, advance) in advances {
        advance.commit(host, slot)?;
    }
    if tx.nonce_key == 0 {
        host.state_mut()
            .account(&caller)?
            .set_nonce(sender_nonce + 1);
    } else {
        write_nonce_2d(host, caller, tx.nonce_key, tx.nonce + 1)?;
    }
    intrinsic = intrinsic.saturating_add(aa_extra_gas);
    initial_state_gas += std::mem::take(&mut host.ext_mut().native_state_gas);
    validate_intrinsic_gas(tx.gas_limit, intrinsic, initial_state_gas)?;
    validate_execution_gas_limit_cap(host.version(), tx.gas_limit, intrinsic, floor_gas)?;

    // Warm the call and reserve its maximum spend.
    host.state_mut().prewarm(&caller);
    warm_base_accounts(host, tx.to);
    warm_access_list(host, &tx.access_list);

    let effective_gas_cost = U256::from(tx.gas_limit).saturating_mul(gas_price);
    CwHooks::before_execution(host, envelope, caller, effective_gas_cost)?;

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
    req: TxRequest<'_, '_, CwEvmTypes, AaEnvelope>,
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

    // The transaction journal retains loaded slots even when a frame reverts.
    // An unchanged count means the call accessed no new manager slots.
    let authorization_slots = req
        .host
        .state()
        .loaded_accounts()
        .find(|(address, _)| **address == ACCOUNT_MANAGER_ADDRESS)
        .map_or(0, |(_, slots)| slots.count());
    let frame = prepare_initial_frame(
        req.host,
        caller,
        sender_nonce,
        tx.to,
        &tx.data,
        tx.value,
        &mut tx_gas,
    )?;
    let result =
        execute_initial_frame(req.host, frame, &mut tx_gas, execution_gas_limit, reservoir)?;
    let settlement = GasSettlement {
        caller,
        gas_price,
        gas_limit: tx.gas_limit,
        floor_gas,
        initial_state_gas,
        result,
    };

    // The registry authenticates fee-free validator calls during execution.
    // A failed call invalidates the transaction.
    if tx.auth_mode == AaAuthMode::VoteKeys as u8 {
        if !settlement.result.is_success() {
            return Err(invalid("validator call refused"));
        }
        return evm2::ethereum::finalize_gas(req.host, settlement);
    }
    let mut settled = CwHooks::settle_transaction(req.host, req.envelope, settlement)?;
    settled.ext.authorization_slots = authorization_slots;

    // Debit the session for the gas charged, including on a paid revert.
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
    use crate::{DEFAULT_CHAIN_ID, aa::wots::wallet::Wallet, build_evm};
    use alloy_consensus::transaction::Recovered;
    use commonware_cryptography::Secret;
    use evm2::{
        env::BlockEnv,
        evm::{AccountInfo, InMemoryDB},
    };

    #[test]
    fn collecting_signatures_cannot_replace_local_authorization() {
        // Prepare a funded account and its first signed payment.
        let wallet = Wallet::native(&Secret::new([91; 32]), DEFAULT_CHAIN_ID);
        let sender = wallet.address();
        let call = TxAaNative {
            chain_id: DEFAULT_CHAIN_ID,
            sender,
            auth_mode: AaAuthMode::BootstrapPq as u8,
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
        let tx = wallet.payment(call.clone(), 1, 0, |_| true).unwrap();
        let recovered = Recovered::new_unchecked(CwTxEnvelope::from(tx), sender);
        let build = |extension| {
            let mut db = InMemoryDB::default();
            db.insert_account_info(&sender, AccountInfo::default().with_balance(U256::MAX));
            let block = BlockEnv::<CwEvmTypes> {
                gas_limit: U256::from(1_000_000),
                ext: crate::CwBlockEnv {
                    extension,
                    ..Default::default()
                },
                ..Default::default()
            };
            build_evm(DEFAULT_CHAIN_ID, block, db, [])
        };

        wots::OPENING_CHECKS.set(0);

        // A changed witness leaves the signing digest unchanged. It must be checked.
        let mut altered = recovered.inner().as_aa_native().unwrap().clone();
        let mut bytes = altered.signers[0].signature.to_vec();
        bytes[9] ^= 1;
        altered.signers[0].signature = bytes.into();
        let forged = Recovered::new_unchecked(CwTxEnvelope::from(altered), sender);

        // A relay cannot enable a handler missing from the active revision.
        let mut inactive = build(None);
        assert!(matches!(
            Check::prepare(&mut inactive, &recovered),
            Err(HandlerError::UnsupportedTransactionType(TX_AA_NATIVE_TYPE))
        ));

        // A host can reuse the native format under its own rules. Decode
        // with that host so both witnesses reach its registered handler.
        let composed = crate::Extension {
            id: B256::repeat_byte(7),
            ..crate::NATIVE_AA
        };
        let mut custom = build(Some(composed));
        let decode = |tx: &CwTxEnvelope| {
            let bytes = tx.as_aa_native().unwrap().encode_2718();
            let (tx, signer) = composed.decode_custom(&bytes, DEFAULT_CHAIN_ID).unwrap();
            Recovered::new_unchecked(tx, signer)
        };
        assert!(custom.validate_tx(&decode(forged.inner())).is_err());
        custom.validate_tx(&decode(recovered.inner())).unwrap();
        assert_eq!(wots::OPENING_CHECKS.get(), 2);
        wots::OPENING_CHECKS.set(0);

        // Collecting a witness cannot prime a local check or consume an opening,
        // even when the next request reuses the same EVM.
        let mut evm = build(Some(crate::NATIVE_AA));
        let checks = Check::prepare(&mut evm, &forged).unwrap();
        assert!(Check::authenticate(checks).iter().all(Option::is_none));
        assert_eq!(wots::OPENING_CHECKS.get(), 0);
        assert!(evm.validate_tx(&forged).is_err());
        assert_eq!(wots::OPENING_CHECKS.get(), 1);

        // Only a verified opening can advance the spending key.
        assert!(evm.transact(&recovered).unwrap().commit().is_success());
        assert_eq!(wots::OPENING_CHECKS.get(), 2);

        // After the signing key advances, even identical bytes must fail.
        let next = wallet
            .payment(TxAaNative { nonce: 1, ..call }, 1, 1, |_| true)
            .unwrap();
        let next = Recovered::new_unchecked(CwTxEnvelope::from(next), sender);

        // The same key and nonce cannot authorize a change of recipient.
        let mut redirected = next.inner().as_aa_native().unwrap().clone();
        redirected.to = TxKind::Call(Address::repeat_byte(0x43));
        let redirected = Recovered::new_unchecked(CwTxEnvelope::from(redirected), sender);
        assert!(evm.transact(&redirected).is_err());
        assert!(evm.transact(&next).unwrap().commit().is_success());
        assert!(evm.transact(&next).is_err());
    }

    fn registered_call() -> TxAaNative {
        TxAaNative {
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
        }
    }

    #[test]
    fn registered_wallet_rejects_slot_zero_before_reservation() {
        let mut tx = registered_call();
        let wallet = Wallet::registered(&Secret::new([9; 32]), tx.chain_id, tx.sender, 0);
        let unavailable = |_| panic!("reserved a position for an invalid slot");

        // Neither a single owner nor a cosigner can use a zero signing slot.
        assert!(wallet.payment(tx.clone(), 0, 1, unavailable).is_err());
        tx.signers[0].key_slot = 0;
        assert!(wallet.cosign(&tx, 1, unavailable).is_err());

        // The same position remains available to a real owner.
        tx.signers[0].key_slot = 1;
        let signed = wallet.payment(tx.clone(), 1, 1, |_| true).unwrap();
        assert_eq!(
            signed.signers[0].signature,
            wallet.cosign(&tx, 1, |_| true).unwrap()
        );
    }

    #[test]
    fn tx_aa_native_2718_roundtrip_and_non_malleability() {
        let mut tx = registered_call();

        // Slot pairs follow the four independent fields in the batch.
        // Cross a full Keccak rate block and the maximum signer count.
        for (size, count) in [(0, 0), (135, 1), (136, 2), (137, 3), (288, MAX_AA_SIGNERS)] {
            let mut input = tx.clone();
            input.data = Bytes::from(vec![0x93; size]);
            input.bootstrap_spec = Bytes::from(vec![0x51; 2 * size]);
            input
                .access_list
                .0
                .push(alloy_eips::eip2930::AccessListItem {
                    address: input.sender,
                    storage_keys: vec![B256::repeat_byte(0x64); count],
                });
            input.signers = (1..=count)
                .map(|index| AaSignerWitness {
                    key_slot: index as u16,
                    signature: Bytes::new(),
                })
                .collect();
            let prepared = AaEnvelope::from(input.clone());
            assert_eq!(prepared.digest, input.signing_digest());
            assert_eq!(prepared.account, crate::aa::slot_account_meta(input.sender));
            assert_eq!(prepared.slots.len(), count);
            for (slots, signer) in prepared.slots.iter().zip(&input.signers) {
                assert_eq!(
                    slots.meta,
                    crate::aa::slot_key_meta(input.sender, signer.key_slot)
                );
                assert_eq!(
                    slots.id,
                    crate::aa::slot_key_id(input.sender, signer.key_slot)
                );
            }
        }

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

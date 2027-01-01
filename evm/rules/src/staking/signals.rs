//! Fee-free upgrade endorsements from the active validator roster. The
//! registry records one endorsement per validator per epoch. An admin
//! contract can count endorsements before scheduling a rules change.

use super::{
    CURRENT_IDS_BASE, History, IValidatorManager, MAX_KEY_BYTES, MAX_VALIDATORS, SLOT_COUNT,
    key_id_lookup_slot, member_id_slot, voting,
};
use crate::TxAaNative;
use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall as _;
use commonware_codec::Encode as _;
use commonware_cryptography::{Hasher as _, PublicKey, Signer};
use commonware_cryptography_keccak::Keccak256;
use evm2::precompiles::PrecompileId;

pub(super) const REGISTRY: PrecompileId = PrecompileId::custom("VALIDATOR_MANAGER_UPGRADE_V1");
pub(super) const NAMESPACE: &[u8] = b"_COMMONWARE_EVM_UPGRADE_SIGNAL_V1";
pub(super) const VERIFY_GAS: u64 = 128_000;

// Include the largest supported SLH-DSA encoding. The registry also checks
// the exact widths of the installed identity and signature types.
const MAX_SIGNATURE_BYTES: usize = 49_856;
const MAX_CALL_BYTES: usize =
    4 + 5 * 32 + 2 * 32 + MAX_KEY_BYTES.next_multiple_of(32) + MAX_SIGNATURE_BYTES;

pub(super) fn message(chain_id: u64, name: &[u8], epoch: u64, rules: B256) -> Vec<u8> {
    [
        &chain_id.to_be_bytes()[..],
        &epoch.to_be_bytes(),
        rules.as_slice(),
        name,
    ]
    .concat()
}

/// Sign an endorsement for the current epoch with the validator's identity key.
pub fn sign<S: Signer>(key: &S, chain_id: u64, epoch: u64, rules: B256) -> S::Signature {
    let name = key.public_key().encode();
    key.sign(NAMESPACE, &message(chain_id, &name, epoch, rules))
}

fn sender_bytes(name: &[u8]) -> Address {
    let hash = Keccak256::hash(&[b"_COMMONWARE_EVM_UPGRADE_SENDER_V1", name]);
    Address::from_word(hash.0.into())
}

/// Synthetic sender used to queue validator endorsements.
pub fn sender<P: PublicKey>(name: &P) -> Address {
    sender_bytes(&name.encode())
}

/// Wrap an endorsement for submission. Obtain the index from the active
/// registry roster. A relayer may update the index without resigning.
pub fn transaction<P: PublicKey>(
    chain_id: u64,
    block_gas_limit: u64,
    index: u16,
    name: &P,
    epoch: u64,
    rules: B256,
    signature: &P::Signature,
) -> TxAaNative {
    let name = Bytes::from(name.encode());
    let sender = sender_bytes(&name);
    let access = access_list(index, &name, epoch);
    let data = IValidatorManager::signalUpgradeCall {
        index,
        name,
        epoch,
        rules,
        signature: Bytes::from(signature.encode()),
    }
    .abi_encode();
    voting::transaction_with_call(
        chain_id,
        block_gas_limit,
        sender,
        epoch,
        data.into(),
        access,
    )
}

// Reuse two slots at each active roster index. Edits to the pending roster
// leave these indices intact for the rest of the active epoch.
//
//   index i   [epoch + 1 | rules hash]
//   index i+1 [epoch + 1 | rules hash]
pub(super) fn slots(index: usize) -> [U256; 2] {
    let base = 0x3000 + 2 * index;
    [U256::from(base), U256::from(base + 1)]
}

fn access_list(index: u16, name: &[u8], epoch: u64) -> AccessList {
    let index = usize::from(index);
    let history = History::for_epoch(epoch);
    // A preceding committee edit can change which roster storage is read.
    voting::registry_access(
        [
            history.tag,
            history.count,
            member_id_slot(history.ids, index),
            SLOT_COUNT,
            member_id_slot(CURRENT_IDS_BASE, index),
            key_id_lookup_slot(name),
        ]
        .into_iter()
        .chain(slots(index)),
    )
}

pub(super) fn decode(input: &[u8]) -> Result<IValidatorManager::signalUpgradeCall, &'static str> {
    if input.len() > MAX_CALL_BYTES {
        return Err("oversized upgrade endorsement");
    }
    let call = IValidatorManager::signalUpgradeCall::abi_decode_validate(input)
        .map_err(|_| "invalid upgrade endorsement call")?;
    if usize::from(call.index) >= MAX_VALIDATORS
        || call.rules.is_zero()
        || !(1..=MAX_KEY_BYTES).contains(&call.name.len())
        || !(1..=MAX_SIGNATURE_BYTES).contains(&call.signature.len())
        || call.abi_encode() != input
    {
        return Err("noncanonical upgrade endorsement");
    }
    Ok(call)
}

pub(super) fn validate(tx: &TxAaNative) -> Result<(), String> {
    let call = decode(&tx.data)?;
    if call.epoch != tx.nonce
        || sender_bytes(&call.name) != tx.sender
        || access_list(call.index, &call.name, call.epoch) != tx.access_list
    {
        return Err("invalid upgrade endorsement envelope".into());
    }
    Ok(())
}

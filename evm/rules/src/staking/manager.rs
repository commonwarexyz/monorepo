//! Admin calls edit the pending membership and the stable address table.

use super::{
    CURRENT_IDS_BASE, CwEvmTypes, History, IValidatorManager as Manager, MAX_KEY_BYTES,
    MAX_VALIDATORS, Member, SLOT_ADMIN, SLOT_COUNT, SLOT_MIN_COUNT, SLOT_REGISTRY_COUNT,
    Submission, VALIDATOR_PRECOMPILE_ADDRESS, decode_key_words, encode_key_words, endpoint_slots,
    key_id_lookup_slot, member_id_slot, registry_key_word_slot, submission,
};
use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::SolCall;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_utils::Array;
use evm2::{
    Evm,
    evm::precompile::PrecompileOutput,
    interpreter::{GasTracker, Message, MessageKind},
    precompiles::{PrecompileError, PrecompileResult},
};
use std::collections::BTreeSet;

const fn revert(reason: &'static [u8]) -> PrecompileError {
    PrecompileError::Revert(Bytes::from_static(reason))
}

const COLD_SLOAD_GAS: u64 = 2_100;
const SSTORE_SET_GAS: u64 = 20_000;

fn read_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    slot: U256,
) -> Result<U256, PrecompileError> {
    gas.spend(COLD_SLOAD_GAS)?;
    Ok(evm
        .state_mut()
        .storage_slot(&VALIDATOR_PRECOMPILE_ADDRESS, slot)?
        .current())
}

fn write_slot(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    slot: U256,
    value: U256,
) -> Result<(), PrecompileError> {
    gas.spend(SSTORE_SET_GAS)?;
    // The fixed history ring is reserved for committee transitions. Charging
    // its first fill to one edit could prevent a full committee from rotating.
    let cost = evm
        .version()
        .gas_params
        .get(evm2::version::GasId::SstoreSetState);
    let mut entry = evm
        .state_mut()
        .storage_slot(&VALIDATOR_PRECOMPILE_ADDRESS, slot)?;
    if !value.is_zero()
        && entry.current().is_zero()
        && entry.original().is_zero()
        && !History::contains(slot)
    {
        gas.spend_state(cost)?;
    }
    entry.set(value);
    Ok(())
}

// A follower can see earlier writes claimed by the proposer before it
// verifies them. Bound counts and lengths before allocating or narrowing.
fn read_count(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    slot: U256,
) -> Result<usize, PrecompileError> {
    let count = read_slot(evm, gas, slot)?;
    if count > U256::from(MAX_VALIDATORS) {
        return Err(revert(b"invalid validator count"));
    }
    Ok(count.to())
}

fn read_key_by_id(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    key_id: u64,
) -> Result<Vec<u8>, PrecompileError> {
    let len = read_slot(evm, gas, registry_key_word_slot(key_id, 0))?;
    if len.is_zero() || len > U256::from(MAX_KEY_BYTES) {
        return Err(revert(b"invalid stored key length"));
    }
    let len = len.to::<usize>();
    let word_count = len.div_ceil(32);
    let mut words = Vec::with_capacity(word_count);
    for w in 0..word_count {
        words.push(read_slot(evm, gas, registry_key_word_slot(key_id, w + 1))?);
    }
    Ok(decode_key_words(len, &words))
}

fn read_member_ids(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    base: u64,
    count: usize,
) -> Result<Vec<Member>, PrecompileError> {
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        ids.push(Member::unpack(read_slot(
            evm,
            gas,
            member_id_slot(base, i),
        )?));
    }
    Ok(ids)
}

fn write_member_ids(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    base: u64,
    old_count: usize,
    ids: &[Member],
) -> Result<(), PrecompileError> {
    for (i, &id) in ids.iter().enumerate() {
        write_slot(evm, gas, member_id_slot(base, i), id.pack())?;
    }
    for i in ids.len()..old_count {
        write_slot(evm, gas, member_id_slot(base, i), U256::ZERO)?;
    }
    Ok(())
}

/// Share immutable key bytes across snapshots and rotations.
fn intern_validator_key(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    canonical_key: &[u8],
) -> Result<u64, PrecompileError> {
    let lookup_slot = key_id_lookup_slot(canonical_key);
    let existing = read_slot(evm, gas, lookup_slot)?;
    if !existing.is_zero() {
        return Ok(u64::try_from(existing).map_err(|_| revert(b"invalid key ID"))? - 1);
    }
    let words = encode_key_words(canonical_key)
        .map_err(|_| PrecompileError::Revert(Bytes::from_static(b"invalid key")))?;
    let next_id = u64::try_from(read_slot(evm, gas, SLOT_REGISTRY_COUNT)?)
        .map_err(|_| revert(b"invalid key count"))?;
    let count = next_id
        .checked_add(1)
        .ok_or_else(|| revert(b"key registry full"))?;
    for (w, word) in words.iter().enumerate() {
        write_slot(evm, gas, registry_key_word_slot(next_id, w), *word)?;
    }
    write_slot(evm, gas, lookup_slot, U256::from(count))?;
    write_slot(evm, gas, SLOT_REGISTRY_COUNT, U256::from(count))?;
    Ok(next_id)
}

fn snapshot_before_epoch_mutation(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    members: &[Member],
) -> Result<(), PrecompileError> {
    // A zero tag denotes a bucket untouched since genesis.
    let epoch = evm.block().ext.epoch;
    let history = History::for_epoch(epoch);
    let tag = U256::from(epoch) + U256::ONE;
    if read_slot(evm, gas, history.tag)? == tag {
        return Ok(());
    }

    // Keep the active IDs intact through every subsequent edit in this epoch.
    let old_count = read_count(evm, gas, history.count)?;
    write_member_ids(evm, gas, history.ids, old_count, members)?;
    write_slot(evm, gas, history.count, U256::from(members.len()))?;
    write_slot(evm, gas, history.tag, tag)?;
    Ok(())
}

fn require_admin_and_mutable(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    if message.is_static()
        || message.kind != MessageKind::Call
        || message.destination != VALIDATOR_PRECOMPILE_ADDRESS
        || !message.value.is_zero()
    {
        return Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: direct zero-value mutable call required",
        )));
    }
    let admin_word = read_slot(evm, gas, SLOT_ADMIN)?;
    let admin = Address::from_word(admin_word.into());
    if admin.is_zero() || message.caller != admin {
        return Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: caller is not admin",
        )));
    }
    Ok(())
}

fn endpoint(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    name: u64,
) -> Result<Manager::Endpoint, PrecompileError> {
    let [ingress, egress] = endpoint_slots(name);
    Ok(Manager::Endpoint::from_words([
        read_slot(evm, gas, ingress)?,
        read_slot(evm, gas, egress)?,
    ]))
}

fn write_endpoint(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    name: u64,
    addr: &Manager::Endpoint,
) -> Result<(), PrecompileError> {
    addr.addresses()
        .map_err(|_| revert(b"invalid peer endpoint"))?;
    for (slot, value) in endpoint_slots(name).into_iter().zip(addr.words()) {
        if read_slot(evm, gas, slot)? != value {
            write_slot(evm, gas, slot, value)?;
        }
    }
    Ok(())
}

fn read_submission(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    name: u64,
) -> Result<Option<Submission>, PrecompileError> {
    let first = read_slot(evm, gas, submission::slot(name, 0))?;
    let count = submission::words(first).map_err(|_| revert(b"invalid stored endpoint"))?;
    if count == 0 {
        return Ok(None);
    }
    let mut words = vec![first];
    for i in 1..count {
        words.push(read_slot(evm, gas, submission::slot(name, i))?);
    }
    submission::decode(&words).map_err(|_| revert(b"invalid stored endpoint"))
}

fn write_submission(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    name: u64,
    host: &str,
    port: u16,
) -> Result<(), PrecompileError> {
    let endpoint =
        Submission::optional(host, port).map_err(|_| revert(b"invalid submission endpoint"))?;
    let words = submission::encode(endpoint.as_ref());

    // Clear the tail when replacing a long DNS name with a shorter address.
    let first = read_slot(evm, gas, submission::slot(name, 0))?;
    let count = submission::words(first).map_err(|_| revert(b"invalid stored endpoint"))?;
    for i in 0..count.max(words.len()) {
        let value = words.get(i).copied().unwrap_or_default();
        write_slot(evm, gas, submission::slot(name, i), value)?;
    }
    Ok(())
}

fn intern<K: Array>(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    bytes: &[u8],
) -> Result<u64, PrecompileError> {
    let parsed = K::decode(Copying(bytes)).map_err(|_| revert(b"invalid validator key"))?;
    if parsed.encode().as_ref() != bytes {
        return Err(revert(b"noncanonical validator key"));
    }
    intern_validator_key(evm, gas, bytes)
}

fn member_position(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    members: &[Member],
    name: &[u8],
) -> Result<Option<usize>, PrecompileError> {
    let id = read_slot(evm, gas, key_id_lookup_slot(name))?;
    Ok(members
        .iter()
        .position(|m| U256::from(m.name) + U256::ONE == id))
}

fn decode<T: SolCall>(input: &[u8]) -> Result<T, PrecompileError> {
    T::abi_decode_validate(input).map_err(|_| revert(b"invalid validator manager ABI"))
}

pub(super) fn validator_manager_precompile<P: Array, K: Array>(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    // Handle fixed-size queries without scanning the committee.
    gas.spend(2_500)?;
    let input = Bytes::copy_from_slice(evm.message_input(message));
    let selector = *input
        .first_chunk::<4>()
        .ok_or_else(|| revert(b"missing selector"))?;
    let output = |bytes: Vec<u8>| Ok(PrecompileOutput::new(bytes.into()));
    if selector == Manager::getAdminCall::SELECTOR {
        let admin = Address::from_word(read_slot(evm, gas, SLOT_ADMIN)?.into());
        return output(Manager::getAdminCall::abi_encode_returns(&admin));
    }
    if selector == Manager::setAdminCall::SELECTOR {
        require_admin_and_mutable(evm, message, gas)?;
        let admin = decode::<Manager::setAdminCall>(&input)?.newAdmin;
        if admin.is_zero() {
            return Err(revert(b"zero admin"));
        }
        write_slot(
            evm,
            gas,
            SLOT_ADMIN,
            U256::from_be_bytes(admin.into_word().0),
        )?;
        return output(Vec::new());
    }
    let count = read_count(evm, gas, SLOT_COUNT)?;
    if selector == Manager::getValidatorCountCall::SELECTOR {
        return output(Manager::getValidatorCountCall::abi_encode_returns(
            &U256::from(count),
        ));
    }
    if selector == Manager::getValidatorCall::SELECTOR {
        let i = decode::<Manager::getValidatorCall>(&input)?.index;
        if i >= U256::from(count) {
            return Err(revert(b"validator index out of bounds"));
        }
        let member = Member::unpack(read_slot(
            evm,
            gas,
            member_id_slot(CURRENT_IDS_BASE, i.to()),
        )?);
        let name = Bytes::from(read_key_by_id(evm, gas, member.name)?);
        return output(Manager::getValidatorCall::abi_encode_returns(&name));
    }

    // The ABI shows the pending roster. Consensus reads the epoch snapshot.
    let mut members = read_member_ids(evm, gas, CURRENT_IDS_BASE, count)?;
    let missing = || revert(b"validator not found");
    match selector {
        Manager::getValidatorsCall::SELECTOR => {
            let mut names = Vec::with_capacity(count);
            for member in members {
                names.push(Bytes::from(read_key_by_id(evm, gas, member.name)?));
            }
            return output(Manager::getValidatorsCall::abi_encode_returns(&names));
        }
        Manager::isValidatorCall::SELECTOR => {
            let call = decode::<Manager::isValidatorCall>(&input)?;
            let found = member_position(evm, gas, &members, &call.name)?.is_some();
            return output(Manager::isValidatorCall::abi_encode_returns(&found));
        }
        Manager::getSubmissionCall::SELECTOR => {
            let call = decode::<Manager::getSubmissionCall>(&input)?;
            let i = member_position(evm, gas, &members, &call.name)?.ok_or_else(missing)?;
            let endpoint = read_submission(evm, gas, members[i].name)?;
            let result = Manager::getSubmissionReturn {
                host: endpoint
                    .as_ref()
                    .map_or_else(String::new, |s| s.host().to_owned()),
                port: endpoint.as_ref().map_or(0, Submission::port),
            };
            return output(Manager::getSubmissionCall::abi_encode_returns(&result));
        }
        Manager::getPeerCall::SELECTOR => {
            let call = decode::<Manager::getPeerCall>(&input)?;
            let i = member_position(evm, gas, &members, &call.name)?.ok_or_else(missing)?;
            let peer = Manager::getPeerReturn {
                networkKey: read_key_by_id(evm, gas, members[i].key)?.into(),
                endpoint: endpoint(evm, gas, members[i].name)?,
            };
            return output(Manager::getPeerCall::abi_encode_returns(&peer));
        }
        _ => require_admin_and_mutable(evm, message, gas)?,
    }

    // Editing an address alone never copies or replaces the active credentials.
    match selector {
        Manager::setSubmissionCall::SELECTOR => {
            let call = decode::<Manager::setSubmissionCall>(&input)?;
            let i = member_position(evm, gas, &members, &call.name)?.ok_or_else(missing)?;
            write_submission(evm, gas, members[i].name, &call.host, call.port)?;
        }
        Manager::setAddressCall::SELECTOR => {
            let call = decode::<Manager::setAddressCall>(&input)?;
            let i = member_position(evm, gas, &members, &call.name)?.ok_or_else(missing)?;
            write_endpoint(evm, gas, members[i].name, &call.endpoint)?;
        }
        Manager::setNetworkKeyCall::SELECTOR => {
            let call = decode::<Manager::setNetworkKeyCall>(&input)?;
            let i = member_position(evm, gas, &members, &call.name)?.ok_or_else(missing)?;
            let key = intern::<K>(evm, gas, &call.networkKey)?;
            if members
                .iter()
                .enumerate()
                .any(|(j, m)| j != i && m.key == key)
            {
                return Err(revert(b"duplicate network key"));
            }
            snapshot_before_epoch_mutation(evm, gas, &members)?;
            members[i].key = key;
            write_slot(
                evm,
                gas,
                member_id_slot(CURRENT_IDS_BASE, i),
                members[i].pack(),
            )?;
        }
        Manager::addValidatorCall::SELECTOR => {
            if count >= MAX_VALIDATORS {
                return Err(revert(b"max validators reached"));
            }
            let call = decode::<Manager::addValidatorCall>(&input)?;
            let name = intern::<P>(evm, gas, &call.name)?;
            let key = intern::<K>(evm, gas, &call.networkKey)?;
            if members.iter().any(|m| m.name == name || m.key == key) {
                return Err(revert(b"duplicate name or network key"));
            }
            snapshot_before_epoch_mutation(evm, gas, &members)?;
            write_endpoint(evm, gas, name, &call.endpoint)?;
            write_submission(evm, gas, name, &call.host, call.port)?;
            write_slot(
                evm,
                gas,
                member_id_slot(CURRENT_IDS_BASE, count),
                Member { name, key }.pack(),
            )?;
            write_slot(evm, gas, SLOT_COUNT, U256::from(count + 1))?;
        }
        Manager::removeValidatorCall::SELECTOR => {
            let call = decode::<Manager::removeValidatorCall>(&input)?;
            let i = member_position(evm, gas, &members, &call.name)?.ok_or_else(missing)?;
            if U256::from(count) <= read_slot(evm, gas, SLOT_MIN_COUNT)? {
                return Err(revert(b"committee would be too small"));
            }
            snapshot_before_epoch_mutation(evm, gas, &members)?;
            members.remove(i);
            write_member_ids(evm, gas, CURRENT_IDS_BASE, count, &members)?;
            write_slot(evm, gas, SLOT_COUNT, U256::from(members.len()))?;
        }
        Manager::setValidatorsCall::SELECTOR => {
            let call = decode::<Manager::setValidatorsCall>(&input)?;
            let n = call.endpoints.len();
            if n == 0
                || n > MAX_VALIDATORS
                || U256::from(n) < read_slot(evm, gas, SLOT_MIN_COUNT)?
                || call.names.len() != n * P::SIZE
                || call.networkKeys.len() != n * K::SIZE
            {
                return Err(revert(b"invalid committee dimensions"));
            }

            // Keys are fixed-width. Do not let dynamic offsets amplify one
            // encoded public key into an array of attacker-sized byte strings.
            let mut names = BTreeSet::new();
            let mut keys = BTreeSet::new();
            snapshot_before_epoch_mutation(evm, gas, &members)?;
            let previous: BTreeSet<_> = members.drain(..).map(|m| m.name).collect();
            for (i, address) in call.endpoints.iter().enumerate() {
                let name = intern::<P>(evm, gas, &call.names[i * P::SIZE..(i + 1) * P::SIZE])?;
                let key = intern::<K>(evm, gas, &call.networkKeys[i * K::SIZE..(i + 1) * K::SIZE])?;
                if !names.insert(name) || !keys.insert(key) {
                    return Err(revert(b"duplicate name or network key"));
                }
                members.push(Member { name, key });
                write_endpoint(evm, gas, name, address)?;
                if !previous.contains(&name) {
                    write_submission(evm, gas, name, "", 0)?;
                }
            }
            write_member_ids(evm, gas, CURRENT_IDS_BASE, count, &members)?;
            write_slot(evm, gas, SLOT_COUNT, U256::from(n))?;
        }
        _ => return Err(revert(b"unknown validator selector")),
    }
    output(Vec::new())
}

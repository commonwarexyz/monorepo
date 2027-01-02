//! Admin calls edit the pending membership and the stable address table.

use super::{
    CwEvmTypes, History, IValidatorManager as Manager, MAX_KEY_BYTES, MAX_ROSTER_SIZE, Member,
    Roster, SECONDARIES, SLOT_ADMIN, SLOT_MIN_COUNT, SLOT_REGISTRY_COUNT, SLOT_UPGRADE_COUNT,
    Submission, VALIDATOR_PRECOMPILE_ADDRESS, VALIDATORS, decode_key_words, encode_key_words,
    endpoint_slots, enough_proposers, key_id_lookup_slot, member_id_slot, registry_key_word_slot,
    signals, submission, upgrade_slot, voting,
};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize};
use commonware_cryptography::PublicKey;
use commonware_cryptography_wots_c::{
    WotsCKeccakW512,
    consensus::{EpochConfig, EpochRoots},
};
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
    // Each roster has a fixed history ring. Charging its first fill to
    // one edit could prevent a full roster from rotating.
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
    if count > U256::from(MAX_ROSTER_SIZE) {
        return Err(revert(b"invalid roster count"));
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

fn pending(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    roster: Roster,
) -> Result<Vec<Member>, PrecompileError> {
    let count = read_count(evm, gas, roster.count)?;
    let mut members = Vec::with_capacity(count);
    for i in 0..count {
        let word = read_slot(evm, gas, member_id_slot(roster.ids, i))?;
        members.push(Member::unpack(word));
    }
    Ok(members)
}

fn check_proposers(members: &[Member]) -> Result<(), PrecompileError> {
    if !enough_proposers(members.iter().map(|m| m.proposer)) {
        return Err(revert(b"too few proposers"));
    }
    Ok(())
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
    roster: Roster,
    members: &[Member],
) -> Result<(), PrecompileError> {
    // A zero tag denotes a bucket untouched since genesis.
    let epoch = evm.block().ext.epoch;
    let history = roster.history(epoch);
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

fn require_mutable_call(message: &Message<CwEvmTypes>) -> Result<(), PrecompileError> {
    if message.is_static()
        || message.kind != MessageKind::Call
        || message.destination != VALIDATOR_PRECOMPILE_ADDRESS
        || !message.value.is_zero()
    {
        return Err(PrecompileError::Revert(Bytes::from_static(
            b"validator manager: direct zero-value mutable call required",
        )));
    }
    Ok(())
}

fn require_admin_and_mutable(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> Result<(), PrecompileError> {
    require_mutable_call(message)?;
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

fn member_position(members: &[Member], id: U256) -> Option<usize> {
    members
        .iter()
        .position(|m| U256::from(m.name) + U256::ONE == id)
}

fn peer(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    name: &[u8],
) -> Result<Member, PrecompileError> {
    let id = read_slot(evm, gas, key_id_lookup_slot(name))?;
    for roster in [VALIDATORS, SECONDARIES] {
        let members = pending(evm, gas, roster)?;
        if let Some(i) = member_position(&members, id) {
            return Ok(members[i]);
        }
    }
    Err(revert(b"peer not found"))
}

fn add_peer<P: Array, K: Array>(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    roster: Roster,
    name: &[u8],
    key: &[u8],
    endpoint: &Manager::Endpoint,
    proposer: bool,
) -> Result<u64, PrecompileError> {
    // Names identify live addresses and each handshake key belongs to one peer.
    let mut peers = pending(evm, gas, roster)?;
    let index = peers.len();
    if index >= MAX_ROSTER_SIZE {
        return Err(revert(b"peer roster full"));
    }
    let name = intern::<P>(evm, gas, name)?;
    let key = intern::<K>(evm, gas, key)?;
    let other = if roster == VALIDATORS {
        SECONDARIES
    } else {
        VALIDATORS
    };
    let others = pending(evm, gas, other)?;
    if peers
        .iter()
        .chain(&others)
        .any(|m| m.name == name || m.key == key)
    {
        return Err(revert(b"duplicate name or network key"));
    }

    // Only a new voter can raise the required number of proposers.
    snapshot_before_epoch_mutation(evm, gas, roster, &peers)?;
    let member = Member {
        name,
        key,
        proposer,
    };
    peers.push(member);
    if roster == VALIDATORS {
        check_proposers(&peers)?;
    }
    write_endpoint(evm, gas, name, endpoint)?;
    write_slot(evm, gas, member_id_slot(roster.ids, index), member.pack())?;
    write_slot(evm, gas, roster.count, U256::from(peers.len()))?;
    Ok(name)
}

fn decode<T: SolCall>(input: &[u8]) -> Result<T, PrecompileError> {
    T::abi_decode_validate(input).map_err(|_| revert(b"invalid validator manager ABI"))
}

fn active_roster(
    evm: &mut Evm<'_, CwEvmTypes>,
    gas: &mut GasTracker,
    epoch: u64,
) -> Result<(u64, usize), PrecompileError> {
    let history = VALIDATORS.history(epoch);
    let tag = read_slot(evm, gas, history.tag)?;
    let expected = voting::tag(epoch);
    if tag > expected {
        return Err(revert(b"invalid active roster tag"));
    }
    if tag == expected {
        Ok((history.ids, read_count(evm, gas, history.count)?))
    } else {
        Ok((VALIDATORS.ids, read_count(evm, gas, VALIDATORS.count)?))
    }
}

fn signal_upgrade<P: PublicKey>(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    require_mutable_call(message)?;
    if evm.tx_env().ext.role != crate::TxAuthRole::VoteKeys {
        return Err(revert(b"expected a fee-free validator endorsement"));
    }
    let call = signals::decode(evm.message_input(message)).map_err(|err| revert(err.as_bytes()))?;
    let epoch = evm.block().ext.epoch;
    if call.epoch != epoch
        || call.name.len() != P::SIZE
        || call.signature.len() != P::Signature::SIZE
    {
        return Err(revert(b"wrong endorsement epoch or identity encoding"));
    }

    // Check the tag and the active seat before decoding or verifying a signature.
    let index = usize::from(call.index);
    let [tag_slot, rules_slot] = signals::slots(index);
    let tag = voting::tag(epoch);
    if read_slot(evm, gas, tag_slot)? >= tag {
        return Err(revert(b"endorsement already recorded"));
    }
    let (base, count) = active_roster(evm, gas, epoch)?;
    if index >= count {
        return Err(revert(b"invalid active validator index"));
    }
    let member = Member::unpack(read_slot(evm, gas, member_id_slot(base, index))?);
    if U256::from(member.name) + U256::ONE != read_slot(evm, gas, key_id_lookup_slot(&call.name))? {
        return Err(revert(b"not an active validator at this index"));
    }

    gas.spend(signals::VERIFY_GAS)?;
    let name = P::decode(Copying(&call.name)).map_err(|_| revert(b"invalid validator name"))?;
    let signature = P::Signature::decode(Copying(&call.signature))
        .map_err(|_| revert(b"invalid validator signature"))?;
    let signed = signals::message(evm.version().chain_id, &call.name, epoch, call.rules);
    if !name.verify(signals::NAMESPACE, &signed, &signature) {
        return Err(revert(b"unauthorized upgrade endorsement"));
    }

    // The journal commits the tag and choice together.
    write_slot(evm, gas, tag_slot, tag)?;
    write_slot(evm, gas, rules_slot, U256::from_be_bytes(call.rules.0))?;
    Ok(PrecompileOutput::new(Bytes::new()))
}

pub(super) fn with_signals<P: PublicKey, K: Array>(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    let epoch = evm.block().ext.epoch;
    let data = match input.first_chunk::<4>().copied() {
        Some(Manager::signalUpgradeCall::SELECTOR) => {
            gas.spend(2_500)?;
            return signal_upgrade::<P>(evm, message, gas);
        }
        Some(Manager::getActiveValidatorCountCall::SELECTOR) => {
            gas.spend(2_500)?;
            decode::<Manager::getActiveValidatorCountCall>(input)?;
            let (_, count) = active_roster(evm, gas, epoch)?;
            Manager::getActiveValidatorCountCall::abi_encode_returns(&U256::from(count))
        }
        Some(Manager::getActiveValidatorCall::SELECTOR) => {
            gas.spend(2_500)?;
            let index = usize::from(decode::<Manager::getActiveValidatorCall>(input)?.index);
            let (base, count) = active_roster(evm, gas, epoch)?;
            if index >= count {
                return Err(revert(b"invalid active validator index"));
            }
            let member = Member::unpack(read_slot(evm, gas, member_id_slot(base, index))?);
            let name = Bytes::from(read_key_by_id(evm, gas, member.name)?);
            Manager::getActiveValidatorCall::abi_encode_returns(&name)
        }
        Some(Manager::getUpgradeSignalCall::SELECTOR) => {
            gas.spend(2_500)?;
            let index = usize::from(decode::<Manager::getUpgradeSignalCall>(input)?.index);
            let (_, count) = active_roster(evm, gas, epoch)?;
            if index >= count {
                return Err(revert(b"invalid active validator index"));
            }
            let [tag_slot, rules_slot] = signals::slots(index);
            let rules = if read_slot(evm, gas, tag_slot)? == voting::tag(epoch) {
                B256::from(read_slot(evm, gas, rules_slot)?)
            } else {
                B256::ZERO
            };
            Manager::getUpgradeSignalCall::abi_encode_returns(&rules)
        }
        _ => return validator_manager_precompile::<P, K>(evm, message, gas),
    };
    Ok(PrecompileOutput::new(data.into()))
}

pub(super) fn with_voting<K: Array, E: EpochConfig>(
    evm: &mut Evm<'_, CwEvmTypes>,
    message: &Message<CwEvmTypes>,
    gas: &mut GasTracker,
) -> PrecompileResult {
    let input = evm.message_input(message);
    match input.first_chunk::<4>().copied() {
        Some(Manager::getVoteKeysCall::SELECTOR) => {
            gas.spend(2_500)?;
            let call = decode::<Manager::getVoteKeysCall>(input)?;
            voting::Identity::decode(Copying(&call.name))
                .map_err(|_| revert(b"invalid validator name"))?;
            let first = voting::base(&call.name, call.epoch);
            let mut bytes = Bytes::new();
            if read_slot(evm, gas, first)? == voting::tag(call.epoch) {
                let width = EpochRoots::<WotsCKeccakW512, E>::SIZE;
                let mut words = Vec::with_capacity(width.div_ceil(32));
                for i in 1..=width.div_ceil(32) {
                    words.push(read_slot(evm, gas, first.wrapping_add(U256::from(i)))?);
                }
                bytes = decode_key_words(width, &words).into();
            }
            Ok(PrecompileOutput::new(
                Manager::getVoteKeysCall::abi_encode_returns(&bytes).into(),
            ))
        }
        Some(Manager::registerVoteKeysCall::SELECTOR) => {
            // Only the pending membership can supply keys. A relayer may
            // update the array index after a membership edit.
            require_mutable_call(message)?;
            if evm.tx_env().ext.role != crate::TxAuthRole::VoteKeys {
                return Err(revert(b"expected a voting registration"));
            }
            gas.spend(2_500)?;
            let call = decode::<Manager::registerVoteKeysCall>(input)?;
            let name = voting::Identity::decode(Copying(&call.name))
                .map_err(|_| revert(b"invalid validator name"))?;
            let index = usize::from(call.index);
            if index >= read_count(evm, gas, VALIDATORS.count)? {
                return Err(revert(b"invalid validator index"));
            }
            let member =
                Member::unpack(read_slot(evm, gas, member_id_slot(VALIDATORS.ids, index))?);
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            if U256::from(member.name) + U256::ONE != id {
                return Err(revert(b"not a pending validator"));
            }

            // Accept only the first valid publication for this name and epoch.
            let epoch = evm
                .block()
                .ext
                .epoch
                .checked_add(1)
                .ok_or_else(|| revert(b"last epoch"))?;
            let record = voting::Registration::<E>::decode(Copying(&call.registration))
                .map_err(|_| revert(b"invalid voting registration"))?;
            let chain = evm.version().chain_id;
            if record.epoch_id != epoch
                || record.roots.label != voting::label::<E>(chain, &name, epoch)
            {
                return Err(revert(b"wrong voting tree or epoch"));
            }
            let tag = read_slot(evm, gas, voting::base(&call.name, epoch))?;
            if tag == voting::tag(epoch) {
                return Err(revert(b"already registered"));
            }
            gas.spend(voting::VERIFY_GAS)?;
            if !record.verify(&name, &voting::namespace(chain)) {
                return Err(revert(b"unauthorized voting registration"));
            }

            // The EVM journal commits the tag and every root together.
            for (slot, value) in voting::words(&call.name, epoch, &record.roots.encode())
                .map_err(|_| revert(b"invalid voting key width"))?
            {
                write_slot(evm, gas, slot, value)?;
            }
            Ok(PrecompileOutput::new(Bytes::new()))
        }
        _ => with_signals::<voting::Identity, K>(evm, message, gas),
    }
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
    if selector == Manager::getUpgradeCall::SELECTOR {
        let count = u64::try_from(read_slot(evm, gas, SLOT_UPGRADE_COUNT)?)
            .map_err(|_| revert(b"invalid upgrade count"))?;
        let (epoch, rules) = if let Some(index) = count.checked_sub(1) {
            let slot = upgrade_slot(index);
            (
                read_slot(evm, gas, slot)?,
                read_slot(evm, gas, slot + U256::ONE)?,
            )
        } else {
            (U256::ZERO, U256::ZERO)
        };
        return output(Manager::getUpgradeCall::abi_encode_returns(
            &Manager::getUpgradeReturn {
                epoch: epoch
                    .try_into()
                    .map_err(|_| revert(b"invalid activation epoch"))?,
                rules: rules.into(),
            },
        ));
    }
    if selector == Manager::scheduleUpgradeCall::SELECTOR {
        require_admin_and_mutable(evm, message, gas)?;
        let change = decode::<Manager::scheduleUpgradeCall>(&input)?;
        let current = evm.block().ext.epoch;
        if change.epoch <= current || change.rules.is_zero() {
            return Err(revert(b"expected a future epoch and a rules hash"));
        }

        // No local code lookup here. All nodes must agree on the scheduling
        // transaction even if only some have installed the new software.
        let count = u64::try_from(read_slot(evm, gas, SLOT_UPGRADE_COUNT)?)
            .map_err(|_| revert(b"invalid upgrade count"))?;
        if let Some(index) = count.checked_sub(1)
            && read_slot(evm, gas, upgrade_slot(index))? > U256::from(current)
        {
            return Err(revert(b"upgrade already scheduled"));
        }
        let slot = upgrade_slot(count);
        write_slot(evm, gas, SLOT_UPGRADE_COUNT, U256::from(count) + U256::ONE)?;
        write_slot(evm, gas, slot, U256::from(change.epoch))?;
        write_slot(
            evm,
            gas,
            slot + U256::ONE,
            U256::from_be_bytes(change.rules.0),
        )?;
        return output(Vec::new());
    }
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
    if selector == Manager::getValidatorCountCall::SELECTOR {
        let count = read_count(evm, gas, VALIDATORS.count)?;
        return output(Manager::getValidatorCountCall::abi_encode_returns(
            &U256::from(count),
        ));
    }
    if selector == Manager::getValidatorCall::SELECTOR {
        let i = decode::<Manager::getValidatorCall>(&input)?.index;
        if i >= U256::from(read_count(evm, gas, VALIDATORS.count)?) {
            return Err(revert(b"validator index out of bounds"));
        }
        let member = Member::unpack(read_slot(evm, gas, member_id_slot(VALIDATORS.ids, i.to()))?);
        let name = Bytes::from(read_key_by_id(evm, gas, member.name)?);
        return output(Manager::getValidatorCall::abi_encode_returns(&name));
    }

    // The ABI shows the pending roster. Consensus reads the epoch snapshot.
    match selector {
        Manager::getValidatorsCall::SELECTOR | Manager::getSecondariesCall::SELECTOR => {
            let voters = selector == Manager::getValidatorsCall::SELECTOR;
            let members = pending(evm, gas, if voters { VALIDATORS } else { SECONDARIES })?;
            let mut names = Vec::with_capacity(members.len());
            for member in members {
                names.push(Bytes::from(read_key_by_id(evm, gas, member.name)?));
            }
            return output(if voters {
                Manager::getValidatorsCall::abi_encode_returns(&names)
            } else {
                Manager::getSecondariesCall::abi_encode_returns(&names)
            });
        }
        Manager::isSecondaryCall::SELECTOR => {
            let call = decode::<Manager::isSecondaryCall>(&input)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            let found = member_position(&pending(evm, gas, SECONDARIES)?, id).is_some();
            return output(Manager::isSecondaryCall::abi_encode_returns(&found));
        }
        Manager::isValidatorCall::SELECTOR => {
            let call = decode::<Manager::isValidatorCall>(&input)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            let found = member_position(&pending(evm, gas, VALIDATORS)?, id).is_some();
            return output(Manager::isValidatorCall::abi_encode_returns(&found));
        }
        Manager::isProposerCall::SELECTOR => {
            let call = decode::<Manager::isProposerCall>(&input)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            let members = pending(evm, gas, VALIDATORS)?;
            let proposer = member_position(&members, id).is_some_and(|i| members[i].proposer);
            return output(Manager::isProposerCall::abi_encode_returns(&proposer));
        }
        Manager::getSubmissionCall::SELECTOR => {
            let call = decode::<Manager::getSubmissionCall>(&input)?;
            let member = peer(evm, gas, &call.name)?;
            let endpoint = if member.proposer {
                read_submission(evm, gas, member.name)?
            } else {
                None
            };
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
            let member = peer(evm, gas, &call.name)?;
            let peer = Manager::getPeerReturn {
                networkKey: read_key_by_id(evm, gas, member.key)?.into(),
                endpoint: endpoint(evm, gas, member.name)?,
            };
            return output(Manager::getPeerCall::abi_encode_returns(&peer));
        }
        _ => require_admin_and_mutable(evm, message, gas)?,
    }

    // Keys must be unique across both rosters. Address edits apply to all
    // retained keys for a name and leave the roster snapshots unchanged.
    match selector {
        Manager::setSubmissionCall::SELECTOR => {
            let call = decode::<Manager::setSubmissionCall>(&input)?;
            let members = pending(evm, gas, VALIDATORS)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            let i = member_position(&members, id).ok_or_else(|| revert(b"validator not found"))?;
            if !members[i].proposer {
                return Err(revert(b"not a proposer"));
            }
            write_submission(evm, gas, members[i].name, &call.host, call.port)?;
        }
        Manager::setProposerCall::SELECTOR => {
            let call = decode::<Manager::setProposerCall>(&input)?;
            let mut members = pending(evm, gas, VALIDATORS)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            let i = member_position(&members, id).ok_or_else(|| revert(b"validator not found"))?;
            if members[i].proposer == call.proposer {
                return output(Vec::new());
            }
            snapshot_before_epoch_mutation(evm, gas, VALIDATORS, &members)?;
            members[i].proposer = call.proposer;
            check_proposers(&members)?;

            // A departing proposer keeps its relay through the current epoch.
            // Promotion must never restore a previous registration.
            if call.proposer {
                write_submission(evm, gas, members[i].name, "", 0)?;
            }
            write_slot(
                evm,
                gas,
                member_id_slot(VALIDATORS.ids, i),
                members[i].pack(),
            )?;
        }
        Manager::setAddressCall::SELECTOR => {
            let call = decode::<Manager::setAddressCall>(&input)?;
            let member = peer(evm, gas, &call.name)?;
            write_endpoint(evm, gas, member.name, &call.endpoint)?;
        }
        Manager::setNetworkKeyCall::SELECTOR => {
            let call = decode::<Manager::setNetworkKeyCall>(&input)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&call.name))?;
            let members = pending(evm, gas, VALIDATORS)?;
            let secondaries = pending(evm, gas, SECONDARIES)?;
            let (roster, peers, i) = [(VALIDATORS, &members), (SECONDARIES, &secondaries)]
                .into_iter()
                .find_map(|(roster, peers)| member_position(peers, id).map(|i| (roster, peers, i)))
                .ok_or_else(|| revert(b"peer not found"))?;
            let mut member = peers[i];
            let key = intern::<K>(evm, gas, &call.networkKey)?;
            if members
                .iter()
                .chain(&secondaries)
                .any(|m| m.name != member.name && m.key == key)
            {
                return Err(revert(b"duplicate network key"));
            }
            snapshot_before_epoch_mutation(evm, gas, roster, peers)?;
            member.key = key;
            write_slot(evm, gas, member_id_slot(roster.ids, i), member.pack())?;
        }
        Manager::addValidatorCall::SELECTOR => {
            let call = decode::<Manager::addValidatorCall>(&input)?;
            if !call.proposer && (!call.host.is_empty() || call.port != 0) {
                return Err(revert(b"not a proposer"));
            }
            let name = add_peer::<P, K>(
                evm,
                gas,
                VALIDATORS,
                &call.name,
                &call.networkKey,
                &call.endpoint,
                call.proposer,
            )?;
            if call.proposer {
                write_submission(evm, gas, name, &call.host, call.port)?;
            }
        }
        Manager::addSecondaryCall::SELECTOR => {
            let call = decode::<Manager::addSecondaryCall>(&input)?;
            add_peer::<P, K>(
                evm,
                gas,
                SECONDARIES,
                &call.name,
                &call.networkKey,
                &call.endpoint,
                false,
            )?;
        }
        Manager::removeValidatorCall::SELECTOR | Manager::removeSecondaryCall::SELECTOR => {
            let (roster, name) = if selector == Manager::removeValidatorCall::SELECTOR {
                (
                    VALIDATORS,
                    decode::<Manager::removeValidatorCall>(&input)?.name,
                )
            } else {
                (
                    SECONDARIES,
                    decode::<Manager::removeSecondaryCall>(&input)?.name,
                )
            };
            let mut peers = pending(evm, gas, roster)?;
            let id = read_slot(evm, gas, key_id_lookup_slot(&name))?;
            let i = member_position(&peers, id).ok_or_else(|| revert(b"peer not found"))?;
            let old_count = peers.len();
            if roster == VALIDATORS && U256::from(old_count) <= read_slot(evm, gas, SLOT_MIN_COUNT)?
            {
                return Err(revert(b"committee would be too small"));
            }
            snapshot_before_epoch_mutation(evm, gas, roster, &peers)?;
            peers.remove(i);
            if roster == VALIDATORS {
                check_proposers(&peers)?;
            }
            write_member_ids(evm, gas, roster.ids, old_count, &peers)?;
            write_slot(evm, gas, roster.count, U256::from(peers.len()))?;
        }
        Manager::setValidatorsCall::SELECTOR => {
            let call = decode::<Manager::setValidatorsCall>(&input)?;
            let n = call.endpoints.len();
            if n == 0
                || n > MAX_ROSTER_SIZE
                || call.proposers.len() != n
                || U256::from(n) < read_slot(evm, gas, SLOT_MIN_COUNT)?
                || call.names.len() != n * P::SIZE
                || call.networkKeys.len() != n * K::SIZE
            {
                return Err(revert(b"invalid committee dimensions"));
            }

            // Keys are fixed-width. Do not let dynamic offsets amplify one
            // encoded public key into an array of attacker-sized byte strings.
            let mut members = pending(evm, gas, VALIDATORS)?;
            let count = members.len();
            let secondaries = pending(evm, gas, SECONDARIES)?;
            let mut names: BTreeSet<_> = secondaries.iter().map(|m| m.name).collect();
            let mut keys: BTreeSet<_> = secondaries.iter().map(|m| m.key).collect();
            snapshot_before_epoch_mutation(evm, gas, VALIDATORS, &members)?;
            let previous: BTreeSet<_> = members
                .drain(..)
                .filter(|m| m.proposer)
                .map(|m| m.name)
                .collect();
            for (i, address) in call.endpoints.iter().enumerate() {
                let name = intern::<P>(evm, gas, &call.names[i * P::SIZE..(i + 1) * P::SIZE])?;
                let key = intern::<K>(evm, gas, &call.networkKeys[i * K::SIZE..(i + 1) * K::SIZE])?;
                if !names.insert(name) || !keys.insert(key) {
                    return Err(revert(b"duplicate name or network key"));
                }
                let proposer = call.proposers[i];
                members.push(Member {
                    name,
                    key,
                    proposer,
                });
                write_endpoint(evm, gas, name, address)?;
                if proposer && !previous.contains(&name) {
                    write_submission(evm, gas, name, "", 0)?;
                }
            }
            check_proposers(&members)?;
            write_member_ids(evm, gas, VALIDATORS.ids, count, &members)?;
            write_slot(evm, gas, VALIDATORS.count, U256::from(n))?;
        }
        _ => return Err(revert(b"unknown validator selector")),
    }
    output(Vec::new())
}

//! A validator signs the network, tree dimensions, epoch and roots. Anyone
//! can forward that single authorization to 0x0200 without a funded account.
//!
//! ```text
//!     active e           finalized boundary          active e + 1
//!   register(e + 1)  --> commit then install  -->   use votes(e + 1)
//!
//!   per name        e - 3   e - 2   e - 1   e   e + 1
//!                   |---- retained peer sets ---|  pending
//! ```

use super::{
    CURRENT_IDS_BASE, IValidatorManager, MAX_KEY_BYTES, MAX_VALIDATORS, PEER_HISTORY, PolicyError,
    SLOT_COUNT, StateSnapshot, VALIDATOR_PRECOMPILE_ADDRESS, decode_key_words, encode_key_words,
    key_id_lookup_slot, member_id_slot, signals,
};
use crate::{AaAuthMode, CwEvmTypes, TxAaNative, evm::TX_GAS_CAP};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize};
use commonware_cryptography::Hasher as _;
use commonware_cryptography_keccak::Keccak256;
use commonware_cryptography_slh_dsa::{self as slh, SlhDsaShake128f};
use commonware_cryptography_wots_c::{
    WotsCKeccakW512,
    consensus::{EpochConfig, EpochRegistration, EpochRoots},
};
use evm2::{Evm, precompiles::PrecompileId};

pub(super) const REGISTRY: PrecompileId =
    PrecompileId::custom("VALIDATOR_MANAGER_WOTS_C_UPGRADE_V1");

/// Stable validator identity for WOTS+C registration and fallback votes.
pub type Identity = slh::PublicKey<SlhDsaShake128f>;
/// A validator uses this SLH-DSA key even in epochs without a voting tree.
pub type IdentityKey = slh::PrivateKey<SlhDsaShake128f>;

pub(super) const VERIFY_GAS: u64 = 128_000;

/// The registration rules must match even when two tree layouts encode to
/// the same number of bytes.
pub fn profile<E: EpochConfig>() -> B256 {
    B256::from(
        Keccak256::hash(&[
            b"_COMMONWARE_EVM_WOTS_C_KECCAK_W512_SLH_DSA_SHAKE_128F_LAYOUT",
            &(E::NUM_ROOTS as u64).to_be_bytes(),
            &(E::SUBTREE_HEIGHT as u64).to_be_bytes(),
            &VERIFY_GAS.to_be_bytes(),
        ])
        .0,
    )
}

/// A tree belongs to one validator, chain, epoch and layout. This also
/// prevents a second validator from submitting a copy of an existing record.
pub fn label<E: EpochConfig>(chain_id: u64, name: &Identity, epoch: u64) -> [u8; 16] {
    let digest = Keccak256::hash(&[
        b"_COMMONWARE_EVM_WOTS_C_KECCAK_W512_SLH_DSA_SHAKE_128F_VOTE_LABEL",
        &(E::NUM_ROOTS as u64).to_be_bytes(),
        &(E::SUBTREE_HEIGHT as u64).to_be_bytes(),
        &chain_id.to_be_bytes(),
        name.as_ref(),
        &epoch.to_be_bytes(),
    ]);
    *digest.first_chunk().expect("Keccak-256 output")
}

/// The signed public record submitted to the registry.
pub type Registration<E> = EpochRegistration<Identity, WotsCKeccakW512, E>;

pub(super) fn namespace(chain_id: u64) -> Vec<u8> {
    [
        b"_COMMONWARE_EVM_WOTS_C_KECCAK_W512_SLH_DSA_SHAKE_128F_REGISTRATION".as_slice(),
        &chain_id.to_be_bytes(),
    ]
    .concat()
}

/// Sign only the roots generated for this validator and target epoch.
pub fn sign<E: EpochConfig>(
    signer: &IdentityKey,
    chain_id: u64,
    epoch: u64,
    roots: EpochRoots<WotsCKeccakW512, E>,
) -> Registration<E> {
    Registration::sign(signer, &namespace(chain_id), epoch, roots)
}

/// The validator's current registry index is a hint. The contract checks
/// the name at that index before accepting the signature.
fn call<E: EpochConfig>(
    index: u16,
    name: &Identity,
    record: &Registration<E>,
) -> (Bytes, AccessList) {
    let name = Bytes::copy_from_slice(&name.encode());
    let access = access_list(
        index,
        &name,
        record.epoch_id,
        EpochRoots::<WotsCKeccakW512, E>::SIZE,
    );
    let data = IValidatorManager::registerVoteKeysCall {
        index,
        name,
        registration: Bytes::copy_from_slice(&record.encode()),
    }
    .abi_encode();
    (data.into(), access)
}

fn access_list(index: u16, name: &[u8], epoch: u64, width: usize) -> AccessList {
    let first = base(name, epoch);
    let words = width.div_ceil(32);
    registry_access(
        [
            SLOT_COUNT,
            member_id_slot(CURRENT_IDS_BASE, usize::from(index)),
            key_id_lookup_slot(name),
        ]
        .into_iter()
        .chain((0..=words).map(|i| first.wrapping_add(U256::from(i)))),
    )
}

pub(super) fn registry_access(keys: impl IntoIterator<Item = U256>) -> AccessList {
    AccessList(vec![AccessListItem {
        address: VALIDATOR_PRECOMPILE_ADDRESS,
        storage_keys: keys.into_iter().map(B256::from).collect(),
    }])
}

/// Sender used for indexing and queueing a validator's registrations.
/// No account at this address authorizes a call or pays a fee.
pub fn sender(name: &Identity) -> Address {
    let hash = Keccak256::hash(&[b"_COMMONWARE_EVM_VOTE_SENDER", name.as_ref()]);
    Address::from_word(hash.0.into())
}

/// Wrap a validator's signed record for fee-free submission through the node.
/// The target epoch takes the place of an account nonce. The block still
/// reserves gas and pays the byte floor out of its execution budget.
pub fn transaction<E: EpochConfig>(
    chain_id: u64,
    block_gas_limit: u64,
    index: u16,
    name: &Identity,
    record: &Registration<E>,
) -> TxAaNative {
    let (data, access_list) = call(index, name, record);
    transaction_with_call(
        chain_id,
        block_gas_limit,
        sender(name),
        record.epoch_id,
        data,
        access_list,
    )
}

pub(super) fn transaction_with_call(
    chain_id: u64,
    block_gas_limit: u64,
    sender: Address,
    epoch: u64,
    data: Bytes,
    access_list: AccessList,
) -> TxAaNative {
    TxAaNative {
        chain_id,
        sender,
        auth_mode: AaAuthMode::VoteKeys as u8,
        nonce_key: 0,
        nonce: epoch,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: 0,
        gas_limit: block_gas_limit.min(TX_GAS_CAP),
        to: TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS),
        value: U256::ZERO,
        data,
        access_list,
        access_mode: 0,
        bootstrap_spec: Bytes::new(),
        signers: Vec::new(),
    }
}

// The validator signs the record itself. The wrapper carries a fixed
// registry call with exactly the access list for that record.
pub(crate) fn validate(tx: &TxAaNative) -> Result<(), String> {
    if tx.to != TxKind::Call(VALIDATOR_PRECOMPILE_ADDRESS)
        || !tx.value.is_zero()
        || tx.max_fee_per_gas != 0
        || tx.max_priority_fee_per_gas != 0
        || tx.nonce_key != 0
        || !tx.bootstrap_spec.is_empty()
        || !tx.signers.is_empty()
    {
        return Err("invalid validator transaction fields".into());
    }
    match tx.data.first_chunk::<4>().copied() {
        Some(IValidatorManager::registerVoteKeysCall::SELECTOR) => validate_roots(tx),
        Some(IValidatorManager::signalUpgradeCall::SELECTOR) => signals::validate(tx),
        _ => Err("invalid fee-free validator call".into()),
    }
}

fn validate_roots(tx: &TxAaNative) -> Result<(), String> {
    const RECORD_PREFIX: usize = u64::SIZE + slh::Signature::<SlhDsaShake128f>::SIZE;
    const MAX_CALL_BYTES: usize = 4
        + 3 * 32
        + 2 * 32
        + Identity::SIZE.next_multiple_of(32)
        + (RECORD_PREFIX + MAX_KEY_BYTES).next_multiple_of(32);
    if tx.data.len() > MAX_CALL_BYTES {
        return Err("oversized vote registration".into());
    }
    let call = IValidatorManager::registerVoteKeysCall::abi_decode_validate(&tx.data)
        .map_err(|_| "invalid vote registration call")?;
    let name = Identity::decode(Copying(&call.name)).map_err(|_| "invalid validator name")?;
    let width = call
        .registration
        .len()
        .checked_sub(RECORD_PREFIX)
        .filter(|w| (1..=MAX_KEY_BYTES).contains(w))
        .ok_or("invalid voting key width")?;
    if usize::from(call.index) >= MAX_VALIDATORS
        || sender(&name) != tx.sender
        || call.abi_encode() != tx.data.as_ref()
        || tx.access_list != access_list(call.index, &call.name, tx.nonce, width)
    {
        return Err("noncanonical vote registration".into());
    }
    Ok(())
}

// A successful call to an empty address would otherwise grant a free receipt.
pub(crate) fn enabled(host: &Evm<'_, CwEvmTypes>, tx: &TxAaNative) -> bool {
    let epoch = host.block().ext.epoch;
    let ids = host.precompiles().precompile_ids();
    let wots = ids.contains(&(VALIDATOR_PRECOMPILE_ADDRESS, REGISTRY));
    match tx.data.first_chunk::<4>().copied() {
        Some(IValidatorManager::registerVoteKeysCall::SELECTOR) => {
            wots && epoch.checked_add(1) == Some(tx.nonce)
        }
        Some(IValidatorManager::signalUpgradeCall::SELECTOR) => {
            epoch == tx.nonce
                && (wots || ids.contains(&(VALIDATOR_PRECOMPILE_ADDRESS, signals::REGISTRY)))
        }
        _ => false,
    }
}

pub(super) fn base(name: &[u8], epoch: u64) -> U256 {
    let bucket = epoch % (PEER_HISTORY as u64 + 1);
    U256::from_be_bytes(
        Keccak256::hash(&[b"_COMMONWARE_EVM_VOTE_KEYS", &bucket.to_be_bytes(), name]).0,
    )
}

pub(super) fn tag(epoch: u64) -> U256 {
    U256::from(epoch) + U256::ONE
}

pub(super) fn words(
    name: &[u8],
    epoch: u64,
    roots: &[u8],
) -> Result<impl Iterator<Item = (U256, U256)> + use<>, PolicyError> {
    let first = base(name, epoch);
    let mut words = encode_key_words(roots)?;
    // Every record has the chain's fixed width. Use the length word for
    // the epoch tag so old roots cannot reappear after a missed renewal.
    words[0] = tag(epoch);
    Ok(words
        .into_iter()
        .enumerate()
        .map(move |(i, word)| (first.wrapping_add(U256::from(i)), word)))
}

pub(super) async fn read(
    state: &impl StateSnapshot,
    name: &[u8],
    epoch: u64,
    width: usize,
) -> Result<Option<Bytes>, PolicyError> {
    let first = base(name, epoch);
    let stored = state.storage(VALIDATOR_PRECOMPILE_ADDRESS, first).await?;
    if stored > tag(epoch) {
        return Err(PolicyError::InvalidCommittee(
            "epoch predates voting key history".into(),
        ));
    }
    if stored != tag(epoch) {
        return Ok(None);
    }
    let mut words = Vec::with_capacity(width.div_ceil(32));
    for i in 1..=width.div_ceil(32) {
        words.push(
            state
                .storage(
                    VALIDATOR_PRECOMPILE_ADDRESS,
                    first.wrapping_add(U256::from(i)),
                )
                .await?,
        );
    }
    Ok(Some(decode_key_words(width, &words).into()))
}

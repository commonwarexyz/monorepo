//! Lane 0: Direct-Slot Fast-EOA classification and demotion rules.
//!
//! Pure EOA value transfers between accounts with no deployed code and no EIP-7702 delegation
//! designator (`0xef0100...`) can bypass EVM bytecode interpretation. Any contract, precompile,
//! system account, or EIP-7702 delegated EOA is deterministically demoted to the full EVM lane so
//! delegated fallback code always executes.

use crate::state::PreloadedDb;
use alloy_consensus::Transaction as _;
use alloy_primitives::{Address, KECCAK256_EMPTY};
use commonware_evm_rules::{
    ACCOUNT_MANAGER_ADDRESS, EIP2935_HISTORY_ADDRESS, VALIDATOR_PRECOMPILE_ADDRESS,
};

/// EIP-7702 delegation designator prefix (`0xef0100 || 20-byte target`, total 23 bytes).
pub const EIP7702_DELEGATION_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

/// Returns `true` if `code` is an EIP-7702 delegation designator (`0xef0100` + 20-byte address).
pub fn is_eip7702_delegated(code: &[u8]) -> bool {
    code.len() == 23 && code[..3] == EIP7702_DELEGATION_PREFIX
}

/// Returns `true` if `addr` is a precompile or Commonware system contract address that must never
/// take the Fast-EOA bypass.
pub fn is_reserved_address(addr: Address) -> bool {
    let bytes = addr.as_slice();
    // Standard Ethereum precompiles `0x01..=0x11` and Commonware precompiles `0x200..=0x2ff`.
    let is_low_precompile = bytes[..18].iter().all(|&b| b == 0)
        && ((bytes[18] == 0 && bytes[19] >= 1 && bytes[19] <= 0x20) || bytes[18] == 0x02);
    is_low_precompile
        || addr == EIP2935_HISTORY_ADDRESS
        || addr == VALIDATOR_PRECOMPILE_ADDRESS
        || addr == ACCOUNT_MANAGER_ADDRESS
}

/// Returns `true` if `tx` is eligible for Lane 0 Direct-Slot Fast-EOA settlement against
/// `preloaded`.
///
/// Guarantees:
/// - Must be Legacy (`0x00`), EIP-2930 (`0x01`), or EIP-1559 (`0x02`) (never EIP-7702 `0x04` or
///   blob `0x03`).
/// - Must be a plain value transfer (`input.is_empty()`, `to = Some(dest)`).
/// - Neither `sender` nor `dest` is a reserved precompile/system address.
/// - Neither `sender` nor `dest` has contract bytecode or an EIP-7702 delegation designator.
pub fn is_fast_eoa_candidate(
    envelope: &alloy_consensus::TxEnvelope,
    sender: Address,
    preloaded: &PreloadedDb,
) -> bool {
    if matches!(
        envelope,
        alloy_consensus::TxEnvelope::Eip4844(_) | alloy_consensus::TxEnvelope::Eip7702(_)
    ) {
        return false;
    }
    if !envelope.input().is_empty() {
        return false;
    }
    if envelope.access_list().is_some_and(|al| !al.0.is_empty()) {
        return false;
    }
    let Some(dest) = envelope.to() else {
        return false;
    };
    if is_reserved_address(sender) || is_reserved_address(dest) {
        return false;
    }

    // Both sender and recipient must be confirmed plain EOAs (no bytecode and no EIP-7702 code).
    for addr in [sender, dest] {
        let Some(opt_rec) = preloaded.accounts.get(&addr) else {
            return false;
        };
        if let Some(rec) = opt_rec {
            if rec.code_hash != KECCAK256_EMPTY && rec.code_hash != alloy_primitives::B256::ZERO {
                return false;
            }
            if let Some(bc) = preloaded.codes.get(&rec.code_hash)
                && !bc.original_bytes().is_empty()
            {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AccountRecord;
    use alloy_consensus::{Signed, TxEip1559};
    use alloy_primitives::{B256, Bytes, Signature, TxKind, U256, address, keccak256};

    #[test]
    fn demotes_eip7702_delegated_destination_out_of_fast_eoa() {
        let sender = address!("1111111111111111111111111111111111111111");
        let dest = address!("2222222222222222222222222222222222222222");
        let target = address!("3333333333333333333333333333333333333333");

        let mut delegation = Vec::with_capacity(23);
        delegation.extend_from_slice(&EIP7702_DELEGATION_PREFIX);
        delegation.extend_from_slice(target.as_slice());
        assert!(is_eip7702_delegated(&delegation));

        let tx = TxEip1559 {
            chain_id: 1,
            nonce: 0,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 1,
            gas_limit: 21_000,
            to: TxKind::Call(dest),
            value: U256::from(10u64),
            access_list: Default::default(),
            input: Bytes::new(),
        };
        let env = alloy_consensus::TxEnvelope::Eip1559(Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::ZERO,
        ));

        let mut db = PreloadedDb::default();
        db.insert_account(
            sender,
            Some(AccountRecord {
                nonce: 0,
                balance: U256::from(1_000_000u64),
                code_hash: KECCAK256_EMPTY,
            }),
        );
        // Plain EOA destination -> eligible.
        db.insert_account(dest, None);
        assert!(is_fast_eoa_candidate(&env, sender, &db));

        // EIP-7702 delegated destination -> MUST be demoted!
        let del_bytes = Bytes::from(delegation);
        let del_hash = keccak256(&del_bytes);
        db.insert_code(del_hash, del_bytes);
        db.insert_account(
            dest,
            Some(AccountRecord {
                nonce: 1,
                balance: U256::ZERO,
                code_hash: del_hash,
            }),
        );
        assert!(!is_fast_eoa_candidate(&env, sender, &db));
    }
}

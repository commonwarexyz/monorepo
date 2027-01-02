//! Signing state consumed by the installed transaction handler.

use crate::{CwEvmExt, CwEvmTypes};
use alloy_primitives::{Address, B256, U256};
use evm2::{
    Evm,
    evm::{DbResult, StorageSlotHandle},
};

/// A signing word as observed before and after transaction preparation.
/// Equal values record a dependency on a key that was used but not changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningKey {
    /// Account storing this word.
    pub address: Address,
    /// Storage index within the account.
    pub slot: U256,
    /// Value that authorized the transaction.
    pub before: U256,
    /// Value available to the next transaction, even if the user call fails.
    pub after: U256,
}

/// Read or update a signing word in the normal EVM journal. During admission
/// the nonce queue remembers its value across calls. Use this only for keys
/// required by authorization, before entering the reversible call frame.
pub fn signing_key<'a, 'db>(
    host: &'a mut Evm<'db, CwEvmTypes>,
    address: &'a Address,
    slot: U256,
) -> DbResult<StorageSlotHandle<'a, 'db>> {
    if host.ext().admitting {
        let before = host.state_mut().storage_slot(address, slot)?.current();
        let keys = &mut host.ext_mut().signing_keys;
        if !keys
            .iter()
            .any(|key| key.address == *address && key.slot == slot)
        {
            keys.push(SigningKey {
                address: *address,
                slot,
                before,
                after: before,
            });
        }
    }
    host.state_mut().storage_slot(address, slot)
}

impl CwEvmExt {
    /// Suggest a key to preload for this transaction and the next nonce.
    /// The handler must still resolve the live key against the selected parent.
    pub fn hint_signing_key(&mut self, id: B256) {
        if self.admitting {
            self.key_hint.get_or_insert(id);
        }
    }

    /// Take this validation's signing words and optional preload hint.
    /// Publish them only if every witness and the nonce prefix pass admission.
    pub fn take_signing_keys(&mut self) -> (Vec<SigningKey>, Option<B256>) {
        (std::mem::take(&mut self.signing_keys), self.key_hint.take())
    }
}

//! Signature reuse while the proposer discovers one transaction's state reads.
//! Each pass still checks permissions, nonces, balances and gas against its own view.

use super::{AaSignerWitness, CryptoError, wots::Advance};
use crate::{CwEvmTypes, CwTxEnvelope};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, Bytes, U256};
use evm2::{Evm, evm::TxResultWithState, registry::HandlerResult};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Key {
    Implicit(Address),
    // The blob includes the algorithm tag and the entire public key.
    Blob(Bytes),
    // The key ID, current header and spending key bind the label, generation,
    // signing position and one-time public key.
    Payment(B256, U256, U256),
}

#[derive(Clone, Debug)]
struct Verified {
    key: Key,
    signature: Bytes,
    advance: Option<Advance>,
}

/// Successful checks for the witnesses of one signing digest.
/// The final execution and each follower verify the transaction independently.
#[derive(Clone, Debug, Default)]
pub struct ProbeSignatures {
    digest: B256,
    slots: BTreeMap<u16, Verified>,
}

impl ProbeSignatures {
    /// Executes a read-discovery pass, retaining only successful signature checks
    /// across attempts. The caller decides when all state reads are available.
    pub fn transact(
        &mut self,
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
    ) -> HandlerResult<TxResultWithState<CwEvmTypes>> {
        evm.ext_mut().probe = Some(std::mem::take(self));
        let result = evm.transact(tx).map(|executed| executed.detach());
        *self = evm.ext_mut().probe.take().expect("active preload");
        result
    }
}

pub(super) fn verify(
    cache: Option<&mut ProbeSignatures>,
    digest: B256,
    witness: &AaSignerWitness,
    key: impl FnOnce() -> Key,
    check: impl FnOnce() -> Result<Option<Advance>, CryptoError>,
) -> Result<Option<Advance>, CryptoError> {
    let Some(cache) = cache else {
        return check();
    };

    // The digest commits to the ordered slots. The signatures themselves
    // are outside that digest and must also match byte for byte.
    if cache.digest != digest {
        cache.slots.clear();
        cache.digest = digest;
    }
    let key = key();
    if let Some(previous) = cache.slots.get(&witness.key_slot)
        && previous.key == key
        && previous.signature == witness.signature
    {
        return Ok(previous.advance);
    }

    // A miss can change the key seen by the next pass.
    let advance = check()?;
    cache.slots.insert(
        witness.key_slot,
        Verified {
            key,
            signature: witness.signature.clone(),
            advance,
        },
    );
    Ok(advance)
}

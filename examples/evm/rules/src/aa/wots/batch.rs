//! Collect only the cryptographic work. The EVM still checks the live
//! head, advances the lane and charges gas in transaction order.
//!
//! ```text
//! execution     tx 0 ... tx 15   tx 16 ... tx 31   ...  |
//! signatures                  +-> verify 0..16          |
//!                                              +-> ...  |
//!                                                       +-> accept or discard
//! ```

use super::{CryptoError, Head, Key, PAYMENT_NS, PREFIX, Sig};
use crate::{CwEvmTypes, CwTxEnvelope};
use alloy_consensus::transaction::Recovered;
use commonware_cryptography_wots_c::{BatchItem, verify_batch};
use commonware_parallel::Strategy;
use commonware_utils::sync::Mutex;
use evm2::{Evm, evm::TxResultWithState, registry::HandlerResult};

/// All inputs to a single payment verification, captured from one execution.
#[derive(Clone, Debug)]
pub struct Payment {
    pub(super) key: Key,
    pub(super) label: Head,
    pub(super) counter: u64,
    pub(super) message: [u8; 32 + PREFIX],
    pub(super) signature: Sig,
}

impl Payment {
    /// Runs the transaction's admission checks without executing its call.
    /// The caller must verify every returned payment before accepting the transaction.
    pub fn prepare(
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
    ) -> HandlerResult<Vec<Self>> {
        evm.ext_mut().payments = Some(Vec::new());
        let result = evm.validate_tx(tx);
        let checks = evm.ext_mut().payments.take().expect("active payment batch");
        result.map(|()| checks)
    }

    /// Checks one signature immediately.
    pub fn verify(&self) -> Result<(), CryptoError> {
        self.key
            .verify(
                self.label,
                self.counter,
                PAYMENT_NS,
                &self.message,
                &self.signature,
            )
            .then_some(())
            .ok_or(CryptoError::VerificationFailed)
    }

    /// Each verdict belongs to the input at the same index.
    pub fn verify_batch(payments: &[Self]) -> Vec<bool> {
        let items = payments
            .iter()
            .map(|p| BatchItem {
                public_key: &p.key,
                label: p.label,
                counter: p.counter,
                namespace: PAYMENT_NS,
                message: &p.message,
                signature: &p.signature,
            })
            .collect::<Vec<_>>();
        verify_batch(&items)
    }
}

/// A block-local executor borrowed from [`verify_while`].
pub struct Batch<'a> {
    enqueue: &'a (dyn Fn(Vec<Payment>) + Sync),
}

impl Batch<'_> {
    /// Detaches speculative effects. Keep them private until [`verify_while`] succeeds.
    pub fn transact(
        &self,
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
    ) -> HandlerResult<TxResultWithState<CwEvmTypes>> {
        evm.ext_mut().payments = Some(Vec::new());
        let result = evm.transact(tx).map(|executed| executed.detach());
        let payments = evm.ext_mut().payments.take().expect("active payment batch");
        if !payments.is_empty() {
            (self.enqueue)(payments);
        }
        result
    }
}

/// Runs block execution and checks its live WOTS+C witnesses on the same worker pool.
/// A failed signature discards the entire result, including any successful EVM calls.
pub fn verify_while<T>(
    strategy: &impl Strategy,
    execute: impl FnOnce(&Batch<'_>) -> T,
) -> Result<T, CryptoError> {
    const WIDTH: usize = 16;

    // Release the queue before dispatch. The strategy may run a job inline.
    let pending = Mutex::new(Vec::with_capacity(WIDTH));
    let jobs = Mutex::new(Vec::new());
    let enqueue = |payments: Vec<Payment>| {
        let group = {
            let mut pending = pending.lock();
            pending.extend(payments);
            if pending.len() < WIDTH {
                return;
            }
            std::mem::replace(&mut *pending, Vec::with_capacity(WIDTH))
        };
        let job = strategy.spawn(group.len(), move |_| {
            Payment::verify_batch(&group).into_iter().all(|ok| ok)
        });
        jobs.lock().push(job);
    };
    let result = execute(&Batch { enqueue: &enqueue });

    // The last partial group can run locally while workers finish their batches.
    let tail = pending.into_inner();
    let mut valid = tail.is_empty() || Payment::verify_batch(&tail).into_iter().all(|ok| ok);
    for job in jobs.into_inner() {
        valid &= strategy.block_on(job);
    }
    valid
        .then_some(result)
        .ok_or(CryptoError::VerificationFailed)
}

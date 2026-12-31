//! Collect only the cryptographic work. The EVM still checks the live
//! head, advances the key and charges gas in transaction order.
//!
//! ```text
//! execution     collect A    collect B    collect C     |
//! signatures            +--> verify A                   |
//!                                    +--> verify B     |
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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Payment {
    pub(super) key: Key,
    pub(super) label: Head,
    pub(super) counter: u64,
    pub(super) message: [u8; 32 + PREFIX],
    pub(super) signature: Sig,
}

/// A locally verified payment. A relayer approval cannot construct one.
/// The EVM derives the payment again from the live key before reuse.
#[derive(Clone, Debug)]
pub struct Verified(Payment);

impl Verified {
    fn covers(verified: &[Self], payments: &[Payment]) -> bool {
        payments.iter().eq(verified.iter().map(|v| &v.0))
    }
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

    /// Retain the exact inputs of passing checks in their original positions.
    pub fn authenticate(payments: Vec<Self>) -> Vec<Option<Verified>> {
        let valid = Self::verify_batch(&payments);
        payments
            .into_iter()
            .zip(valid)
            .map(|(payment, ok)| ok.then_some(Verified(payment)))
            .collect()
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
        verified: &[Verified],
    ) -> HandlerResult<TxResultWithState<CwEvmTypes>> {
        evm.ext_mut().payments = Some(Vec::new());
        let result = evm.transact(tx).map(|executed| executed.detach());
        let payments = evm.ext_mut().payments.take().expect("active payment batch");

        // Rotation, a different branch or a changed witness can leave
        // the transaction digest unchanged. Compare every verifier input.
        if !payments.is_empty() && !Verified::covers(verified, &payments) {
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
    const WIDTH: usize = 128;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aa::wots::Profile;
    use commonware_cryptography_wots_c::PreparedKey;

    fn payment(seed: u8) -> Payment {
        let label = [seed; 16];
        let counter = 3;
        let message = [seed; 32 + PREFIX];
        let signer = PreparedKey::<Profile>::generate(&[seed; 32], label, counter);
        Payment {
            key: signer.public_key(),
            label,
            counter,
            message,
            signature: signer.sign(PAYMENT_NS, &message),
        }
    }

    #[test]
    fn reuse_requires_the_exact_live_payment() {
        let first = payment(1);
        let second = payment(2);
        let mut forged = first.clone();
        forged.signature = second.signature.clone();

        // Only the valid witnesses receive evidence, in their original order.
        let checks = Payment::authenticate(vec![first.clone(), forged.clone(), second.clone()]);
        assert!(checks[1].is_none());
        let verified: Vec<_> = checks.into_iter().flatten().collect();
        assert!(Verified::covers(
            &verified,
            &[first.clone(), second.clone()]
        ));
        assert!(!Verified::covers(
            &verified,
            &[second.clone(), first.clone()]
        ));
        assert!(!Verified::covers(&verified, std::slice::from_ref(&first)));

        // A different parent can change the live key without changing the envelope.
        let proof = &verified[..1];
        for other in [
            Payment {
                key: second.key,
                ..first.clone()
            },
            Payment {
                label: second.label,
                ..first.clone()
            },
            Payment {
                counter: 4,
                ..first.clone()
            },
            Payment {
                message: second.message,
                ..first.clone()
            },
            forged,
        ] {
            assert!(!Verified::covers(proof, &[other]));
        }
    }
}

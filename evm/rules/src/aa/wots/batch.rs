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
use std::pin::Pin;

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

/// One execution worker's batch, borrowed from [`Verification::collect`].
pub struct Batch<'a> {
    enqueue: &'a mut dyn FnMut(Vec<Payment>),
}

impl Batch<'_> {
    /// Detaches speculative effects. Keep them private until [`Verification::finish`] succeeds.
    pub fn transact(
        &mut self,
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

type Worker = Pin<Box<dyn Future<Output = Result<(), CryptoError>> + Send>>;

/// Signature jobs submitted by one speculative block execution.
///
/// ```text
/// EVM       collect A --- collect B --- finish --> stage writes --+
///               |             |                                   |
/// signatures    +--> check A  +--> check B ------> finish --------+--> check roots
/// ```
#[derive(Default)]
#[must_use = "a speculative block requires successful verification"]
pub struct Verification {
    workers: Mutex<Vec<Worker>>,
}

fn check(payments: &[Payment]) -> Result<(), CryptoError> {
    if payments.is_empty() {
        return Ok(());
    }
    Payment::verify_batch(payments)
        .into_iter()
        .all(|ok| ok)
        .then_some(())
        .ok_or(CryptoError::VerificationFailed)
}

impl Verification {
    /// Start checking live witnesses while the EVM runs. Keep all effects
    /// private until [`Self::finish`] succeeds.
    pub fn collect<T>(
        &self,
        strategy: &impl Strategy,
        execute: impl FnOnce(&mut Batch<'_>) -> T,
    ) -> T {
        const WIDTH: usize = 128;

        // Each worker owns its queue. Only completed groups leave the worker.
        let mut pending = Vec::with_capacity(WIDTH);
        let mut jobs = Vec::new();
        let mut enqueue = |payments: Vec<Payment>| {
            pending.extend(payments);
            if pending.len() >= WIDTH {
                let group = std::mem::replace(&mut pending, Vec::with_capacity(WIDTH));
                jobs.push(strategy.try_spawn(group.len(), move |_| check(&group)));
            }
        };
        let result = execute(&mut Batch {
            enqueue: &mut enqueue,
        });

        // The tail can still run locally. Keep one future per worker for
        // the groups that were handed to the verification pool.
        if !pending.is_empty() || !jobs.is_empty() {
            let tail = check(&pending);
            self.workers.lock().push(Box::pin(async move {
                tail?;
                for job in jobs {
                    job.await?;
                }
                Ok(())
            }));
        }
        result
    }

    /// Reject the entire execution if any witness failed.
    pub async fn finish(self) -> Result<(), CryptoError> {
        for worker in self.workers.into_inner() {
            worker.await?;
        }
        Ok(())
    }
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

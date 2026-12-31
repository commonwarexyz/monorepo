//! Check transaction signatures against the keys observed by the EVM.
//! State changes remain speculative until every worker has succeeded.
//!
//! ```text
//! execution     collect A   collect B   collect C   stage writes --+
//!                   |           |           |                      |
//! verification      +-- check A +-- check B +-- check C -----------+--> seal
//! ```

use super::{CryptoError, KeyType, verify_signature, wots::Payment};
use crate::{CwEvmExt, CwEvmTypes, CwTxEnvelope};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{B256, Bytes};
use commonware_cryptography_wots_c::verify_batch;
use commonware_parallel::Strategy;
use commonware_utils::sync::Mutex;
use evm2::{Evm, evm::TxResultWithState, registry::HandlerResult};
use std::{pin::Pin, sync::Arc};

/// Complete inputs to one account signature check, including the live key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Check(Input);

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant, reason = "Keep the common payment inline")]
enum Input {
    Payment(Payment),
    Stateless {
        kind: KeyType,
        public: Bytes,
        digest: B256,
        signature: Bytes,
    },
}

impl From<Payment> for Check {
    fn from(payment: Payment) -> Self {
        Self(Input::Payment(payment))
    }
}

/// Evidence for one exact signature check made by this node.
/// A relay approval cannot produce it.
#[derive(Clone, Debug)]
pub struct Verified(Check);

impl Verified {
    pub(super) fn covers(verified: &[Self], checks: &[Check]) -> bool {
        checks.iter().eq(verified.iter().map(|v| &v.0))
    }
}

// Only admission can select Relayer. Each block re-derives the inputs,
// even if the proposer has already checked the same transaction bytes.
#[derive(Clone, Debug, Default)]
pub(crate) enum WitnessSource {
    #[default]
    Local,
    Relayer,
    Collect(Vec<Check>),
    Reuse(Arc<[Verified]>),
}

impl WitnessSource {
    pub(super) fn stateless(
        &mut self,
        kind: KeyType,
        public: Bytes,
        digest: B256,
        signature: &Bytes,
    ) -> Result<(), CryptoError> {
        if signature.len() > kind.max_signature_len() {
            return Err(CryptoError::InvalidSignature("oversized witness"));
        }
        self.check(Check(Input::Stateless {
            kind,
            public,
            digest,
            signature: signature.clone(),
        }))
    }

    pub(super) fn check(&mut self, check: Check) -> Result<(), CryptoError> {
        match self {
            Self::Relayer => Ok(()),
            Self::Collect(pending) => {
                pending.push(check);
                Ok(())
            }
            Self::Reuse(verified) if verified.iter().any(|v| v.0 == check) => Ok(()),
            Self::Local | Self::Reuse(_) => check.verify(),
        }
    }

    fn take_checks(&mut self) -> Vec<Check> {
        let Self::Collect(checks) = std::mem::take(self) else {
            unreachable!("transaction has no signature collector")
        };
        checks
    }
}

impl Check {
    /// Runs admission without entering the call. Authenticate every returned
    /// witness before reserving funds or advancing a pending key.
    pub fn prepare(
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
    ) -> HandlerResult<Vec<Self>> {
        evm.ext_mut().witnesses = WitnessSource::Collect(Vec::new());
        let result = evm.validate_tx(tx);
        let checks = evm.ext_mut().witnesses.take_checks();
        result.map(|()| checks)
    }

    fn verify(&self) -> Result<(), CryptoError> {
        match &self.0 {
            Input::Payment(payment) => payment.verify(),
            Input::Stateless {
                kind,
                public,
                digest,
                signature,
            } => verify_signature(*kind, public, *digest, signature),
        }
    }

    // Preserve original signer order across mixed quorums. The WOTS+C
    // primitive batches chain steps. Other schemes use their normal verifier
    // on the same pool of signature workers.
    //
    //   check    A   B   C   D
    //   WOTS+C   0       1
    //   other        B       D
    fn verdicts(checks: &[Self]) -> Vec<bool> {
        let mut items = Vec::with_capacity(checks.len());
        for check in checks {
            if let Input::Payment(payment) = &check.0 {
                items.push(payment.item());
            }
        }
        let payments = verify_batch(&items);
        assert_eq!(payments.len(), items.len());
        if items.len() == checks.len() {
            return payments;
        }
        let mut payments = payments.into_iter();
        checks
            .iter()
            .map(|check| match &check.0 {
                Input::Payment(_) => payments.next().expect("one verdict per payment"),
                Input::Stateless { .. } => check.verify().is_ok(),
            })
            .collect()
    }

    /// Issue evidence only for passing witnesses, retaining the input order.
    pub fn authenticate(checks: Vec<Self>) -> Vec<Option<Verified>> {
        let valid = Self::verdicts(&checks);
        checks
            .into_iter()
            .zip(valid)
            .map(|(check, ok)| ok.then_some(Verified(check)))
            .collect()
    }
}

type Job = Pin<Box<dyn Future<Output = Result<(), CryptoError>> + Send>>;
const WIDTH: usize = 16;

/// Signature work for one speculative execution. Only complete, conflict-free
/// executions can supply checks for the block that will be sealed.
#[derive(Default)]
#[must_use = "a speculative block requires successful verification"]
pub struct Verification {
    workers: Mutex<Vec<Job>>,
}

/// One execution worker's queue of live transaction witnesses.
#[must_use = "submit all checks before finishing verification"]
pub struct Batch<'a, S: Strategy> {
    strategy: &'a S,
    pending: Vec<Check>,
    jobs: Vec<Job>,
}

impl<'a, S: Strategy> Batch<'a, S> {
    /// Collect checks for a sequence of calls on one worker.
    pub fn new(strategy: &'a S) -> Self {
        Self {
            strategy,
            pending: Vec::new(),
            jobs: Vec::new(),
        }
    }

    fn enqueue(&mut self, checks: Vec<Check>) {
        if checks.is_empty() {
            return;
        }
        if self.pending.capacity() == 0 {
            self.pending.reserve(WIDTH);
        }
        self.pending.extend(checks);
        if self.pending.len() >= WIDTH {
            self.dispatch();
        }
    }

    fn dispatch(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let group = std::mem::take(&mut self.pending);
        self.jobs
            .push(Box::pin(self.strategy.try_spawn(group.len(), move |_| {
                Check::verdicts(&group)
                    .into_iter()
                    .all(|ok| ok)
                    .then_some(())
                    .ok_or(CryptoError::VerificationFailed)
            })));
    }

    /// Detach speculative effects. Keep them private until all checks succeed.
    pub fn transact(
        &mut self,
        evm: &mut Evm<'_, CwEvmTypes>,
        tx: &Recovered<CwTxEnvelope>,
        verified: &[Verified],
    ) -> HandlerResult<TxResultWithState<CwEvmTypes>> {
        evm.ext_mut().witnesses = WitnessSource::Collect(Vec::new());
        let result = evm.transact(tx).map(|executed| executed.detach());
        let checks = evm.ext_mut().witnesses.take_checks();

        // A rotation or a different parent can change the key while the
        // transaction digest and every witness byte stay the same.
        if result.is_ok() && !checks.is_empty() && !Verified::covers(verified, &checks) {
            self.enqueue(checks);
        }
        result
    }

    /// A follower may speculate through all calls. A proposer must be able
    /// to omit an invalid call before it changes the input to the next one.
    pub async fn ordered<M: AsMut<CwEvmExt>, T>(
        &mut self,
        machine: &mut M,
        proposing: bool,
        verified: Option<Arc<[Verified]>>,
        execute: impl AsyncFnOnce(&mut M) -> T,
    ) -> T {
        // A canceled database read must leave no permission to defer the next call.
        let guard = Scope(machine);
        guard.0.as_mut().witnesses = if proposing {
            verified.map_or(WitnessSource::Local, WitnessSource::Reuse)
        } else {
            WitnessSource::Collect(Vec::new())
        };
        let output = execute(guard.0).await;
        if !proposing {
            self.enqueue(guard.0.as_mut().witnesses.take_checks());
        }
        output
    }

    /// Flush the tail and return the verdict of all jobs from this worker.
    pub fn finish(
        mut self,
    ) -> impl Future<Output = Result<(), CryptoError>> + Send + 'static + use<S> {
        self.dispatch();
        let jobs = self.jobs;
        async move {
            for job in jobs {
                job.await?;
            }
            Ok(())
        }
    }
}

struct Scope<'a, M: AsMut<CwEvmExt>>(&'a mut M);

impl<M: AsMut<CwEvmExt>> Drop for Scope<'_, M> {
    fn drop(&mut self) {
        self.0.as_mut().witnesses = WitnessSource::Local;
    }
}

impl Verification {
    /// Schedule checks during execution. No worker shares its pending queue.
    pub fn collect<T, S: Strategy>(
        &self,
        strategy: &S,
        execute: impl FnOnce(&mut Batch<'_, S>) -> T,
    ) -> T {
        let mut batch = Batch::new(strategy);
        let result = execute(&mut batch);
        if !batch.pending.is_empty() || !batch.jobs.is_empty() {
            let job = batch.finish();
            self.workers.lock().push(Box::pin(job));
        }
        result
    }

    /// Reject the entire execution if any supplied signature failed.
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
    use commonware_parallel::Sequential;
    use std::task::{Context, Waker};

    struct Machine(CwEvmExt);

    impl AsMut<CwEvmExt> for Machine {
        fn as_mut(&mut self) -> &mut CwEvmExt {
            &mut self.0
        }
    }

    #[test]
    fn cancelled_read_restores_local_verification() {
        let mut machine = Machine(CwEvmExt::default());
        let mut batch = Batch::new(&Sequential);

        // Suspend inside the ordered call, then drop the pending read.
        let mut read = Box::pin(batch.ordered(&mut machine, false, None, async |vm| {
            assert!(matches!(vm.0.witnesses, WitnessSource::Collect(_)));
            std::future::pending::<()>().await;
        }));
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(read);

        // The next call must reject a bad witness immediately.
        assert!(
            machine
                .0
                .witnesses
                .stateless(KeyType::Ed25519, Bytes::new(), B256::ZERO, &Bytes::new())
                .is_err()
        );
    }
}
